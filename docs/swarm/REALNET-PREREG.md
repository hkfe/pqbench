# Real-internet measurement: pre-declared analysis plan

**Status: frozen before any real-internet data was collected (2026-12-10).** The code is under
`scripts/realnet/`; see its README for how to run it. This document fixes what will be reported and how
each quantity is defined. If anything has to change after data collection, the change is reported as a
deviation, next to the original definition.

## Question

A hybrid X25519MLKEM768 ClientHello needs two TCP segments. If the second segment (the *tail*) is lost and
the server ACKs the first segment straight away, a stock Linux client is left with `packets_out == 1`.
Its tail-loss probe then waits `2·SRTT + tcp_rto_min`, capped by an RTO re-armed at that ACK, which is
about 250–400 ms in the lab (DESIGN §13.40, `RESULTS-OVERNIGHT-FINAL.md`, `INFRA-WIDE-FIX.md` §1). Every lab
server was Linux. On the public internet:

- **(a)** what fraction of top sites negotiate X25519MLKEM768?
- **(b)** what fraction ACK a partial ClientHello immediately?
- **(c)** what fraction therefore impose the penalty on a stock Linux client when our own ClientHello tail
  is lost, and how large is the penalty per provider/ASN?

## Design (fixed)

- **Sites:** Tranco list `382KL` (created 2026-12-09, the latest at the time of writing), ranks 1–1000,
  snapshot committed as `scripts/realnet/tranco-382KL-top1000.csv`. The bare domain is tried first, and
  `www.<domain>` if the domain has no IPv4 address or its first control handshake fails. IPv4 only. The
  address resolved once per site is used for all of that site's connections, to limit anycast and DNS
  variation within a site.
- **Per site:** `C1, D1, C2, D2` (C = control, D = the tail dropped). That is 2 connections per condition,
  and never more than 3. Rank order, so the top 300 finish first.
- **Politeness:** one connection at a time; at least 1.0 s between connection starts, and at least 0.3 s
  idle after a connection ends; a normal TLS handshake to port 443 with SNI and ALPN `h2, http/1.1`; no
  HTTP request; close_notify and close right after the handshake; no client identity beyond the TLS stack's
  defaults.
- **Client:** the VM's stock Linux kernel TCP (sysctls recorded in `meta-*.json`, `tcp_rto_min` = 200 ms)
  and Python 3.14's `ssl` with OpenSSL 3.5. Its default ClientHello offers X25519MLKEM768 and X25519 key
  shares, which is the same pair Chrome and Firefox send. The certificate is verified with the system
  roots. A verification failure is recorded, but it does not invalidate the timing, because it happens
  after the ServerHello. The per-destination TCP metrics cache is flushed before every connection
  (`ip tcp_metrics delete <ip>`), so each connection is a cold first contact.
- **Loss:** `scripts/realnet/rn_drop.bpf.c`, a clsact-egress program on the VM's uplink. It is derived
  from `c_egress` / `ch_seg2` in `bpf/pqtc.bpf.c`, and acts only on the one connection whose local source
  port is configured. It steals the first transmission of the ClientHello tail (`TC_ACT_STOLEN`, so to
  TCP this is a path loss). Retransmissions pass. The filter is removed at the end of the run (`finally`,
  plus `--cleanup`).
- **Path:** the VM's uplink must forward packets end to end. Lima's default user-mode network
  (`192.168.5.0/24`, gvisor-tap-vsock) is a userspace TCP proxy: it terminates the VM's TCP connection on
  the Mac, so every ACK the VM sees would come from the proxy, not from the server. The run therefore uses a
  Lima `vzNAT` interface (Virtualization.framework NAT, a kernel NAT on the Mac), with the client socket
  bound to it (`--bind-device`). Before the pilot, a check confirms that SYN-ACK TTLs and options differ
  by server, which shows the path is not proxied. On the vzNAT path: VM → Mac NAT → home router → internet.
- **Capture:** one tcpdump per connection on the uplink, filtered to `host <ip> and tcp port <sport>`.

## Definitions (per connection, from the pcap)

All times are measured from the client's first ClientHello segment leaving (`t_seg1`), except RTT.

- **RTT** = first SYN-ACK arrival − last SYN sent.
- **Time to ServerHello** `sh_ms` = arrival of the server's first data segment (server relative seq 0)
  − `t_seg1`. For an HRR it is the HRR's arrival, because the penalty concerns the first ClientHello.
- **Negotiated group / HRR / version:** parsed from the ServerHello in the control connection
  (`key_share`, `supported_versions`, HRR magic random).
- **Partial ACK:** a server pure ACK (no payload) whose ack number equals the end of the ClientHello head
  segment, while the head is shorter than the record. Its time is `pack_ms`. It is classed:
  - **immediate** if `pack_ms ≤ 1.5·RTT + 10 ms`;
  - **delayed** if it arrives later;
  - **none** if no such ACK arrives. The server then ACKs only once the tail arrives.
- **Tail retransmission:** the first tail transmission seen in the pcap. In a drop trial the original is
  stolen before the capture tap, so this is the retransmission. Its time from `t_seg1` is `retx_ms`. The
  mechanism comes from the kernel counter deltas around the connection: `TCPTimeouts` > 0 means RTO,
  else `TCPLossProbes` > 0 means TLP. The VM is otherwise idle during the run.
- **Server SACK / timestamps / MSS:** from the SYN-ACK options.

**Validity:**
- A *control* connection is valid if it got server data, had no SYN retransmission, and had no
  retransmission in either direction.
- A *drop* connection is valid if it got server data, the BPF reports exactly one drop, and it had no SYN
  retransmission.

## Per-site quantities

- **kex class** (first successful control connection), one of:
  - `pq`: TLS 1.3 ServerHello selecting X25519MLKEM768 with no HRR;
  - `classical`: TLS 1.3 with another group;
  - `hrr`;
  - `tls12`;
  - `unreachable`.
- **quick_ack**: at least one valid drop trial is `immediate`. `quick_ack_all` means every valid drop
  trial is `immediate`.
- **penalty_ms** = median `sh_ms` over valid drop trials − median `sh_ms` over valid controls. A secondary
  version subtracts each connection's own RTT first.
- **penalty_imposed** = `penalty_ms ≥ 2·RTT + 100 ms`, using the median RTT of the controls. Rationale: if
  the server stays silent, the client keeps `packets_out == 2` and its PTO is about 2·SRTT, which is the
  "fast" counterfactual. The rto_min-steered recovery adds 200 ms or more on top of that.

## What will be reported (in `docs/swarm/REALNET-MEASUREMENT.md`)

1. **(a)** The fraction of reachable sites in each kex class, with the HRR and classical groups listed.
2. **(b)** The fraction of analysable sites (at least one valid C and one valid D) with `quick_ack`. Also
   reported: the per-trial class counts, the consistency (`quick_ack_all`), and the partial-ACK delay
   distribution.
3. **(c)** The fraction with `penalty_imposed`, overall and among `pq` sites.
4. **The penalty distribution** (p25 / median / p75 / p90): overall, by partial-ACK class, and per
   provider. The providers are Cloudflare (AS13335), Google (AS15169, 396982 and others), Akamai, Fastly
   (AS54113), AWS CloudFront (AWS's published CLOUDFRONT prefixes), other AWS, Microsoft/Azure, Meta, and
   "other", broken down by AS name where the AS has 2 or more sites. ASNs come from Team Cymru's bulk
   whois, which receives only server IPs.
5. **The retransmission mechanism** (TLP vs RTO), `retx_ms`, and the time from the partial ACK to the
   retransmission, against the model `min(2·SRTT + 200 ms, RTO)`.
6. **The headline numbers for the top 300 and the top 1000** separately, if both finish.
7. **Example pcap timelines** for at least one site per partial-ACK class.
8. **Limitations:** one vantage point (a home network, through the Lima VM's NAT and the Mac), a Linux
   client only, a single run of 2 + 2 connections per site, and CDN anycast and load-balancer variation.

**Expectations, stated in advance (not tests):**
- Linux-terminated CDNs (Cloudflare, Fastly, Akamai, Google) will quick-ACK, because of the receiver's
  quickack mode at connection start.
- Sites behind Windows/Azure front ends may delay the ACK instead.
- PQ support will be high at Cloudflare and Google and low elsewhere.

No hypothesis test is planned. The report is descriptive, with counts and denominators for every
fraction.
