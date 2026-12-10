# Real-internet measurement: the post-quantum ClientHello tail-loss penalty on the top 1,000 websites

Analysis plan frozen before collection: `REALNET-PREREG.md` (PR #30). Code: `scripts/realnet/`. Run 2026-12-10, 13:00–14:11 UTC.
Raw outputs: `realnet/` (summary, per-site CSV, ASN map, run metadata, gzipped per-connection CSV, sample pcap timelines).

**Setup.**
- **Site list:** Tranco 382KL, ranks 1–1000, IPv4 only.
- **Client:** a stock Linux 7.0 kernel (`tcp_rto_min` 200 ms, SACK/RACK/TLP defaults), with Python 3.14 + OpenSSL 3.5.5. Its default ClientHello offers X25519MLKEM768 + X25519, like Chrome and Firefox. It is 1,564–1,588 bytes and left as **2 TCP segments in 775/775 cases**.
- **Per site:** 2 control handshakes and 2 handshakes where **our own** ClientHello tail segment was dropped once, locally, by a per-connection eBPF filter.
- **Path:** the VM's vzNAT path (kernel NAT), so the ACKs seen are the servers' own, not a proxy's.
- **Politeness:** one connection at a time, ≥ 1 s apart, no HTTP request.

## Headline

| | top 300 | top 1,000 |
|---|---|---|
| analysable sites (≥1 valid control and ≥1 valid drop) | 208 | **690** |
| quick-ACK the partial ClientHello | 196 (94 %) | **658 (95.4 %)** |
| **impose the penalty** (penalty ≥ 2·RTT + 100 ms) | 199 (96 %) | **668 (96.8 %)** |
| among sites that negotiate X25519MLKEM768 | 141 / 145 (97 %) | **462 / 470 (98.3 %)** |
| median penalty | 250 ms | **252 ms** (median RTT 23 ms) |

**(a) PQ support** (reachable sites, control connections): X25519MLKEM768 63.5 %; classical TLS 1.3 18.5 % (all X25519); HelloRetryRequest 1.8 %; TLS 1.2 16.3 %. 225 sites were unreachable over IPv4/443 or failed both name forms.

**(b), (c) Penalty.** On 96.8 % of the top sites, losing the second ClientHello packet costs a stock Linux client a **median of 252 ms**, about 11× the median RTT, before the ServerHello arrives. The mechanism matches the lab:
- the server ACKs the first segment immediately (1,412 of 1,516 drop trials);
- the client recovers by **TLP in 1,450 of 1,516 trials**;
- the retransmission comes `2·RTT + 200 ms − 13 ms` (median; p10 −57, p90 +1) after that partial ACK, which is the `2·SRTT + tcp_rto_min` model.

The few sites that do **not** ACK the partial ClientHello immediately pay far less: no partial ACK → median 85 ms (n = 8; e.g. Wikimedia, Netflix). The delayed-ACK class is mixed (n = 33).

## Per provider

| provider | sites | PQ | quick-ACK | penalty imposed | RTT median | penalty median (p90) |
|---|---|---|---|---|---|---|
| Cloudflare | 118 | 114 | 118 | 117 | 17.7 | 243 (251) ms |
| AWS CloudFront | 80 | 80 | 80 | 80 | 19.4 | 245 (262) |
| Google | 70 | 68 | 70 | 69 | 18.4 | 244 (253) |
| Fastly | 61 | 51 | 61 | 61 | 33.3 | 275 (285) |
| Akamai | 50 | 47 | 50 | 50 | 19.7 | 253 (285) |
| Microsoft/Azure | 27 | 7 | 25 | 25 | 27.4 | 254 (1,077) |
| Meta | 9 | 9 | 9 | 9 | 18.2 | 243 (248) |
| AWS (other) | 92 | 27 | 91 | 87 | 26.6 | 267 (772) |
| other ASes | 181 | 66 | 152 | 168 | 70.2 | 345 (997) |

Every major CDN quick-ACKs and imposes the penalty. Anthropic's own front end (AS399358, 2 sites) does too: 246 ms.

## Example (google.com, from `realnet/timelines-sample.txt`)

Control: ClientHello at 17.9 ms, ServerHello at 38 ms. **Drop:** the head is sent at 19.4 ms and the server ACKs it alone at 40.9 ms. The client waits; the TLP resends the tail at **268.0 ms**. The ServerHello arrives at 285.5 ms. Penalty ≈ 247 ms at an 18.6 ms RTT.

## What this means

- **This is no lab artefact:** the penalty identified in the pqbench lab is imposed today by essentially the whole top of the web on Linux/Android clients that offer post-quantum key shares.
- **Server-side reach:** the servers are what trigger it (the quick-ACK), so a server-side change such as ack_hold2 at a handful of CDNs (Cloudflare, CloudFront, Google, Fastly, Akamai: 379 of the 690 analysable sites) would remove the timer penalty for the large majority of top sites. *This is an inference from the lab results; ack_hold2 was not deployed on any real server.*

## Limitations

- **One vantage point:** a home network in Ireland, via the Mac's NAT. Anycast means each provider was measured at the PoP nearest to us.
- **One client stack:** the client is Linux only. macOS/iOS and Windows behave differently, and per DESIGN notes Apple's stack does not re-arm on the partial ACK.
- **One run:** 2 + 2 connections per site, at a single time of day.
- **Packets dropped:** only our own ClientHello tail, once, by design. Natural loss rates on these paths were not measured, so this gives the **per-event** penalty, not how often it happens to users.
- **Deviations from the frozen plan:** none in definitions. The top-300 and top-1,000 rows above are both reported, as planned. The analysis was run after collection, with sudo, because the output directory was root-owned. That is operational only.
