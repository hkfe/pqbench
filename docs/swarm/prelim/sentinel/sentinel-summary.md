# Sentinel prototype: summary (PRELIMINARY, exploratory, not pre-registered)

Connections: 1837; sites with a valid control: 227

## Wire checks (guard conditions, pcap-valid connections)

- sentinel as its own frame: 903 / 903; merged into a larger segment: 0
- exactly one CCS per connection: early CCS sent 903 / 903; OpenSSL's later CCS stripped (TLS 1.3): 762

## Path artifact: ClientHello head lost on the path (head retransmitted; nothing drops the head)

| cond | pcap-valid | head_retx | tail lost on path (no-drop conds) |
|---|---|---|---|
| C | 458 | 5 | 0 |
| D | 454 | 2 | - |
| G | 453 | 187 | 186 |
| H | 450 | 188 | - |

## Tolerance: handshake failures per condition, by site class (from the control)

| class | sites | C fail/n | D fail/n | G fail/n | H fail/n | guard error classes |
|---|---|---|---|---|---|---|
| pq13 | 157 | 2/316 | 0/314 | 0/314 | 2/314 | {'rst': 1} |
| classical13 | 34 | 1/69 | 0/68 | 0/68 | 0/68 | - |
| hrr | 8 | 0/16 | 0/16 | 0/16 | 0/16 | - |
| tls12 | 28 | 1/57 | 0/56 | 48/56 | 48/56 | {'tls:SSLV3_ALERT_UNEXPECTED_MESSAGE': 34, 'tls:SSLV3_ALERT_HANDSHAKE_FAILURE': 8, 'tls:SSLZeroReturnError': 4, 'rst': 2} |

Sites where a guard condition failed but no control/drop connection did:

- #14 hicloudcam.com (tls12): G 2/2 H 2/2 errs tls:SSLV3_ALERT_UNEXPECTED_MESSAGE tls:SSLV3_ALERT_UNEXPECTED_MESSAGE
- #22 mail.ru (tls12): G 2/2 H 2/2 errs tls:SSLV3_ALERT_UNEXPECTED_MESSAGE tls:SSLV3_ALERT_UNEXPECTED_MESSAGE
- #30 triplinkintl.com (tls12): G 2/2 H 2/2 errs tls:SSLV3_ALERT_UNEXPECTED_MESSAGE tls:SSLV3_ALERT_UNEXPECTED_MESSAGE
- #42 fastly.net (tls12): G 2/2 H 2/2 errs tls:SSLV3_ALERT_UNEXPECTED_MESSAGE tls:SSLV3_ALERT_UNEXPECTED_MESSAGE
- #84 baidu.com (tls12): G 2/2 H 2/2 errs tls:SSLV3_ALERT_UNEXPECTED_MESSAGE tls:SSLV3_ALERT_UNEXPECTED_MESSAGE
- #86 qq.com (tls12): G 2/2 H 2/2 errs tls:SSLV3_ALERT_UNEXPECTED_MESSAGE tls:SSLV3_ALERT_UNEXPECTED_MESSAGE
- #87 ntp.org (tls12): G 2/2 H 2/2 errs tls:SSLV3_ALERT_UNEXPECTED_MESSAGE tls:SSLV3_ALERT_UNEXPECTED_MESSAGE
- #93 nginx.org (tls12): G 2/2 H 2/2 errs tls:SSLV3_ALERT_UNEXPECTED_MESSAGE tls:SSLV3_ALERT_UNEXPECTED_MESSAGE
- #124 webex.com (tls12): G 2/2 H 2/2 errs tls:SSLV3_ALERT_HANDSHAKE_FAILURE tls:SSLV3_ALERT_HANDSHAKE_FAILURE
- #126 samsung.com (tls12): G 2/2 H 2/2 errs tls:SSLV3_ALERT_HANDSHAKE_FAILURE tls:SSLV3_ALERT_HANDSHAKE_FAILURE
- #129 nih.gov (tls12): G 2/2 H 2/2 errs tls:SSLV3_ALERT_HANDSHAKE_FAILURE tls:SSLV3_ALERT_HANDSHAKE_FAILURE
- #142 duckdns.org (tls12): G 2/2 H 2/2 errs tls:SSLZeroReturnError tls:SSLZeroReturnError
- #180 archive.ph (tls12): G 2/2 H 2/2 errs tls:SSLV3_ALERT_UNEXPECTED_MESSAGE tls:SSLV3_ALERT_UNEXPECTED_MESSAGE
- #192 quickconnect.to (tls12): G 2/2 H 2/2 errs tls:SSLZeroReturnError tls:SSLZeroReturnError
- #204 archive.is (tls12): G 2/2 H 2/2 errs tls:SSLV3_ALERT_UNEXPECTED_MESSAGE tls:SSLV3_ALERT_UNEXPECTED_MESSAGE
- #209 unity3d.com (tls12): G 2/2 H 2/2 errs tls:SSLV3_ALERT_UNEXPECTED_MESSAGE tls:SSLV3_ALERT_UNEXPECTED_MESSAGE
- #221 comcast.net (tls12): G 2/2 H 2/2 errs tls:SSLV3_ALERT_HANDSHAKE_FAILURE tls:SSLV3_ALERT_HANDSHAKE_FAILURE
- #229 forbes.com (tls12): G 2/2 H 2/2 errs tls:SSLV3_ALERT_UNEXPECTED_MESSAGE tls:SSLV3_ALERT_UNEXPECTED_MESSAGE
- #235 mit.edu (tls12): G 2/2 H 2/2 errs tls:SSLV3_ALERT_UNEXPECTED_MESSAGE tls:SSLV3_ALERT_UNEXPECTED_MESSAGE
- #236 hichina.com (tls12): G 2/2 H 2/2 errs tls:SSLV3_ALERT_UNEXPECTED_MESSAGE tls:SSLV3_ALERT_UNEXPECTED_MESSAGE
- #239 xiaomi.com (tls12): G 2/2 H 2/2 errs tls:SSLV3_ALERT_UNEXPECTED_MESSAGE tls:SSLV3_ALERT_UNEXPECTED_MESSAGE
- #275 linktr.ee (tls12): G 2/2 H 2/2 errs tls:SSLV3_ALERT_UNEXPECTED_MESSAGE tls:SSLV3_ALERT_UNEXPECTED_MESSAGE
- #278 alidns.com (tls12): G 2/2 H 2/2 errs tls:SSLV3_ALERT_UNEXPECTED_MESSAGE tls:SSLV3_ALERT_UNEXPECTED_MESSAGE
- #295 ozon.ru (pq13): G 0/2 H 2/2 errs  rst
- #296 ip-api.com (tls12): G 2/2 H 2/2 errs rst rst

## Does the server SACK the sentinel? (H = guard + tail dropped)

- H connections with the sentinel on the wire: 450; head not lost on the path: 262
- sentinel SACKed (any ACK): 261 / 262 (clean)
- server SACK permitted in SYN-ACK: 261 / 262
- SACK arrival minus RTT, median 3.2 ms (p10 -2.9, p90 10.7)

## Recovery mechanism (kernel counters per connection, tail-dropped conditions, head not lost)

The runner's counter list has no SACK-recovery counter (its name is TCPSackRecovery), so SACK/RACK recovery is inferred as: tail retransmitted, no TLP and no RTO counted.

| cond | n | TLP fired | neither TLP nor RTO (SACK/RACK) | RTO | tail retx − head, median ms | in RTTs |
|---|---|---|---|---|---|---|
| D | 452 | 450 | 0 | 4 | 258.5 | 10.09 |
| H | 262 | 6 | 255 | 2 | 37.8 | 1.55 |

## Recovery time: per-site penalty (median ServerHello time, drop minus no-drop)

`base` = D − C; `guard` = H − G using only connections whose head was not lost on the path; `guard_vs_C` = H(clean) − C(clean).

| class | sites (base / guard) | base p25 / median / p75 | guard p25 / median / p75 | guard_vs_C median | median RTT |
|---|---|---|---|---|---|
| all | 227 / 141 | 244 / **252** / 302 | 25 / **30** / 49 | 30 | 25.1 |
| pq13 | 157 / 113 | 242 / **248** / 268 | 24 / **27** / 41 | 28 | 21.5 |
| classical13 | 34 / 22 | 264 / **353** / 514 | 49 / **86** / 161 | 90 | 75.6 |
| hrr | 8 / 5 | 243 / **249** / 376 | 24 / **26** / 29 | 26 | 20.6 |
| tls12 | 28 / 1 | 283 / **486** / 984 | 356 / **356** / 356 | 268 | 131.7 |

Paired sites: 141; per-site saving (base − guard) median 224 ms (p10 208, p90 338); guard faster at 140 / 141 sites.
Sites whose guard penalty still ≥ 2·RTT + 100 ms: 3: #51 windows.net (811 ms), #97 f5.com (236 ms), #154 trbcdn.net (357 ms)
