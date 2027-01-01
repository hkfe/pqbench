> **Status:** a research synthesis from a 277-agent workflow (`mlkem-packet-bottleneck-research`, 2027-01-01): 24 lenses → 176 ideas → 50 distinct → deep research plus 3 adversarial reviews each → designs → synthesis. **Nothing here beyond the cited pqbench results has been tested.** Items marked *derived* or *unverified* must be checked before any claim. The completeness critic's review is in `ideas/side-proposal-critic.md`; its main corrections are below.

> **Orchestrator notes:**
> - All 50 ideas passed the "fewer than 2 of 3 refuters" rule, so that rule was a weak filter. Use section 5 and the critic for real rejections (e.g. I16, and I11's core claim).
> - The critic's item A2 (no Azure source doc) is a stale-checkout artefact: `RESULTS-DEVBOX-REALSERVER.md` (PR #39) exists on main.
> - Its items A1 and A3–A5 (out-of-date double-loss status; the one-segment reversal sign under per-packet loss; mixed baselines; the 96.8 % denominator) are valid and unfixed here.

# Side proposal: fixing every packet bottleneck that ML-KEM-768 adds to TLS and QUIC

*Intended path: `docs/swarm/SIDE-PROPOSAL-MLKEM-BOTTLENECKS.md`. This is a companion to the ack_hold2 main result. It is built from 50 researched ideas (I01-I50). Each idea went through three adversarial reviews: technical, novelty, and security/compliance/deployability.*

**How to read the numbers.** **Measured** means a pqbench lab or real-network result already in the repo. **Derived** means computed from RFC or kernel formulas together with measured inputs, and never run. **Unverified** means it came from a search summary or memory and must be checked before the write-up. Speculative items are labelled.

---

## 1. Executive summary

### In plain English
A post-quantum key is so big that a browser's first "hello" no longer fits in one network packet. It takes two. The server's reply also grows by about a kilobyte. Extra packets on their own are cheap. The real cost comes from how computers recover when the *last* packet of a message goes missing: Linux waits about a quarter of a second longer than it needs to. We checked 50 ideas for removing these costs. They range from shrinking the key itself to changing timers, packet layouts, routers, QUIC and resumption.

What we found:

1. **Shrinking the key cannot solve the problem.** The most a standards-compliant re-encoding of ML-KEM-768 can save is **28 bytes**. Every bigger saving means leaving the FIPS 203 standard or weakening security. Even when a hello does shrink to one packet, losing that packet still costs about a quarter of a second. What matters is which packet is lost, not how many bytes there are.
2. **The best fixes are about timing and where a fix lives.** Send a tiny extra packet so the loss is noticed quickly. Shorten one timer during the handshake only. Hold back one acknowledgement, which is the ack_hold2 idea. Put each fix on whichever machine actually ends the TCP connection: a CDN edge, a load balancer, or a CDN fetching from an origin.
3. **A few cheap deployment fixes stop outright failures:** MSS clamping in both directions, proxies that wait for the whole hello before routing, a first packet of about 1,200 bytes, and keeping SACK enabled behind SYN-cookie defences. On some paths these turn a handshake that hangs into one that works.

### Technical summary
- ML-KEM-768 adds a 1,184 B encapsulation key (1,216 B hybrid share) to the ClientHello, which becomes 1.6-1.75 KB: 2 TCP segments at MSS 1448, or 2 QUIC Initials. It adds a 1,088 B ciphertext (+32 B X25519) to the server flight. The main cost is the **packets_out==1 probe timeout**. When the server quick-ACKs segment 1 and the tail is lost, the client's TLP is 2·SRTT + tcp_rto_min (RFC 8985 §7.2 allowance). Measured: 247 / 408 ms extra at 20 / 100 ms RTT. On real sites 96.8% of the top 1000 impose it, with a median of 252 ms.
- **Cross-cutting negative result.** A **one-segment hello still pays 227 / 307 ms** (measured) when its only segment is lost, because packets_out==1 again. Once ack_hold2 is deployed, a 2-segment hello costs about 44 / 210 ms per tail event (measured). So **making the hello fit one segment can be worse at low RTT unless a client-side one-segment fix (tail_guard, TLP floor) ships with it.** This finding recurs in I01, I03, I04, I05, I09, I11, I13 and I14.
- The server-flight tail has exactly the same problem (measured 246 / 406 ms, equal for classical and hybrid). The server can fix it alone (measured server TLP floor 70 / 314 ms; derived trailer segment about 30 / 130 ms).
- ML-KEM-768 does **not** on its own reach IW10 (the ciphertext is 7.5% of 14,480 B). It also does not break the QUIC 3x amplification budget, because the 2-Initial hello roughly *doubles* the budget. Both limits bind only when ML-DSA or large RSA certificate chains are added.
- In QUIC the timers work differently. A conforming server ACKs Initials immediately (RFC 9000 §13.2.1), and RFC 9002 sets max_ack_delay = 0 for the handshake, so there is no 200 ms floor. The derived penalty is about 3R. But the cold-start PTO is about 1 s, so **porting ack_hold to QUIC would be harmful**.

---

## 2. Map of every ML-KEM-768 packet bottleneck

| # | Bottleneck | Where | Size / packets / cost | Who can fix it | Main ideas |
|---|---|---|---|---|---|
| B1 | Client key share size | ClientHello | 1,184 B ek (1,216 B hybrid), so CH 1.6-1.75 KB = 2 TCP segments / 2 Initials | Nothing useful inside FIPS 203 (28 B ceiling); standards (512, prediction); client (lean hello) | I01-I04, I07, I14 |
| B2 | ClientHello **tail** loss | client TLP after server quick-ACK | 247 / 408 ms (measured); 252 ms real-site median | Server (ack_hold2); client (tail_guard 29/130, TLP floor); kernel (I26-I30) | I26-I30, I33, I39, I48 |
| B3 | ClientHello **head** loss | RACK reorder window | 29 / 130 ms (measured) | Kernel/config (reordering=1, predicted −8/−28 ms) | I31 |
| B4 | Single-segment hello loss (after any shrink, resumption, classical) | client TLP, packets_out==1 | 227 / 307 ms (measured) | Client only (tail_guard 29/130; TLP floor 50/215) | I09, I14, I26, I27 |
| B5 | Double / burst loss of the first flight | RTO chain | forced 292 / 616 ms; natural slow cluster about 500-620 ms (measured) | Kernel (second probe, LW=2); client (hedge); rto_low | I23, I35, I47 |
| B6 | Server flight +1,088 B ciphertext; lost server-flight tail | server TLP | ECDSA flight 1 → 2 segments; tail 246 / 406 ms (measured) | Server only (TLP floor 70/314 measured; trailer about 30/130 derived) | I18-I21, I27, I34 |
| B7 | initcwnd | server flight | ML-KEM-768 alone does not reach it. Only ML-DSA / large RSA chains (about 15-21 KB) cost +1 RTT | Server (route initcwnd plus BPF clamp); PKI (compression, MTC, AuthKEM) | I08, I18, I19, I22 |
| B8 | QUIC 3x amplification | server first flight before validation | 2×1200 B hello gives 7.2 KB budget; about 5.4 KB left for certs (derived) | Client (third padded Initial); server (coalescing, compression, NEW_TOKEN) | I41, I44 |
| B9 | QUIC Initial tail loss | client PTO | about 3R RFC stacks / 2R Chrome when the head is ACKed; about 1 s cold (derived) | Server (immediate ACK); client (early CRYPTO retransmit, RTT seed, striping) | I40, I42, I43, I45 |
| B10 | QUIC ServerHello straddles 2 datagrams | server Initial | hybrid SH about 1,178 B TLS, about 1,225-1,246 B on the wire (estimate) | Server (coalesce plus Initial PING) | I44 |
| B11 | HRR round trips | wrong key-share guess | +1 RTT plus a second 2-segment hello; 1.8% of top-1000 sites, median 62.7 ms (measured) | Client (DNS prediction, learned cache); server (tuple config) | I12, I13 |
| B12 | Resumption still sends the hybrid share | resumed ClientHello | PSK makes it larger; breaks the TFO single-packet SYN (Meta 2024) | Client (PQ-inherited resumption); standards (pre-keys) | I05, I09, I10, I11 |
| B13 | MTU / PMTUD black holes | first full-size upstream packet is now the hello | handshake fails at default `tcp_mtu_probing=0`; about 3-5 s at =1 (derived) | Client (first flight of at most 1,188 B); operators (clamping); server (PTB) | I17, I36, I37 |
| B14 | Middleboxes / split-hello parsers | L4 SNI routers, DPI, proxies | misrouting or resets (tldr.fail, Traefik CVE-2026-32305 mTLS bypass) | Proxy operator | I15, I39 |
| B15 | SACK stripped by SYN cookies / SYNPROXY | server under flood | head loss becomes RTO (derived); 11 / 775 real sites grant no SACK (measured) | Server (config, BPF ISN cookie) | I38 |
| B16 | Byte order inside the ClientHello | Chrome extension shuffle | SNI past segment 1 in about 43-50% of hybrid Chrome hellos (modelled) | Client (routing-first ordering; dual-use) | I15 |
| B17 | Number of handshakes | connection churn, sharding | every new connection pays B2-B11 again | Server/CDN (ORIGIN, timeouts); client (preconnect) | I46 |

---

## 3. Recommended fix package (ranked by benefit × deployability)

The ranking favours fixes one party can deploy today. Every item is **complementary to ack_hold2**, not a replacement, unless stated. The "pitch" lines are the plain-English versions for judges.

### Tier 1: deploy now, one party, no standard change

**1. Put ack_hold2 on the real TCP terminator (I39c, I48).**
- *Mechanism.* The partial-ClientHello ACK is emitted by whichever kernel terminates TCP: the CDN edge, the L7 proxy, or the backend behind DSR. The realnet data shows 379 of 690 sites behind 5 CDNs, so the policy belongs at the edge. On the origin-pull leg the CDN is the *client*, so it can also ship tail_guard and a handshake-scoped client TLP floor directly.
- *Evidence.* ack_hold2 measured 409 → 208 ms lab lost-tail median (n = 7 vs 15); about 387 → 182 ms on Azure at 88 ms RTT. tail_guard measured 247 → 29 ms (RTT 20).
- *Prior art.* Partly anticipated (INFRA-WIDE-FIX C2).
- *Risks.* The ack_hold2 double-loss non-inferiority test failed (H2) at small n. The guard needs TCP_NODELAY, MSG_EOR, SACK, exactly one CCS, and per-origin gating with retry-without-guard.
- *Experiment.* PREREG I39-PROXY: HAProxy 3-netns, about 29k handshakes. PREREG origin-pull: about 480k handshakes.
- *Pitch:* "Fix the stall on the machine that actually answers the connection."

**2. Server-flight tail package (I21 + I27 server half).**
- *Mechanism.* Send an ACK-eliciting trailer record (an early stateless NewSessionTicket, HTTP/2 SETTINGS, or a zero-length record) in its **own segment** after the server Finished, using MSG_EOR. A lost tail then shows up as a SACK hole and RACK repairs it. The lazy variant sends the trailer only if no client Finished has arrived by max(1.25·RTT, RTT+10 ms), and pairs it with a server TLP floor set by sockops `TCP_BPF_RTO_MIN` and restored once the flight is ACKed.
- *Evidence.* Base srv_tail 246 / 406 ms (measured); server floor 70 / 314 (measured); eager trailer about 30 / 130 and lazy about 50 / 230 (derived).
- *Negative finding.* Go and picotls already send early tickets but **coalesce** them into the flight, so they get no protection (source read).
- *Prior art.* Partly anticipated: RFC 8985 new-data probe; expired Netli patent US7607062.
- *Risks.* Early NSTs on stateful ticket stores create a cache-fill DoS, so use stateless tickets only. The lazy trailer needs the floor in case the trailer itself is lost.
- *Experiment.* PREREG I21: 42k forced + 120k natural handshakes.
- *Pitch:* "One tiny extra packet lets the browser say 'I'm missing the last piece' straight away."

**3. Path and proxy hygiene as a PQ rollout gate (I37, I39, I17/I36-A).**
- *Mechanism.*
  - Clamp MSS on SYN **and** SYN-ACK, using an unscoped `rt mtu` rule on the box that owns the narrow link.
  - Proxies reassemble the whole ClientHello across segments and records before routing, with an inspect timeout of about 3 s (never under 1.5 s), and **fail closed** to the most restrictive route.
  - Clients whose hello exceeds one MSS set `TCP_MAXSEG 1188` before connect on Linux and macOS. It is read-only on Windows.
- *Evidence.*
  - With ICMP filtered and no clamp, the default `tcp_mtu_probing=0` means the handshake never completes; `=1` detects the black hole about 3 s after the first transmission (kernel source; derived).
  - The 1188 cap keeps hellos up to about 2,352 B in 2 segments (derived).
  - HAProxy with inspect-delay 100 ms misroutes every single-tail-loss PQ connection on stock servers (derived: the head-to-tail gap is about 3·RTT + 200 ms).
  - Traefik CVE-2026-32305 shows misrouting to a default config is an **mTLS bypass**, not only a failure.
- *Prior art.* Mostly anticipated (nftables docs, HAProxy manual, tldr.fail).
- *Risks.* Clamping pushes minimal PQ hellos over the segment boundary into B2, so ship clamping with ack_hold2. The how-often-black-holes-happen question is unmeasured: no organisation has published a low-MTU PQ failure rate.
- *Experiment.* I37 4-node topology (about 100k handshakes); I36 black-hole filter on `s_ingress` (about 11 h run).
- *Pitch:* "Some VPN paths silently drop the big post-quantum hello forever; we show two router settings and one smaller first packet that stop it."

**4. HRR avoidance (I12, I13).**
- *Mechanism.* DNS key-share prediction (draft-ietf-tls-key-share-prediction-05, SvcParamKey 9) plus a per-origin learned group cache. Add an **asymmetric trust rule**: drop a PQ share only on a DNSSEC-validated record or local policy; drop classical shares on any record. Write the cache only after authentication (rustls writes its `kx_hint` at ServerHello, before certificate verification, which allows poisoning). Server side: use OpenSSL tuple syntax, never a legacy single tuple.
- *Evidence.* 14 of about 770 sites HRR'd; median 62.7 ms, about 1.2 RTT (measured). Cloudflare origin HRR fell 52% → 3.7% and p90 improved by more than 150 ms (Cloudflare blog; only partly re-verified).
- *Key security finding.* Servers using a legacy single-tuple list (`X25519MLKEM768:X25519`) choose by offered key share **in both preference modes**. A forged no-PQ DNS record could therefore downgrade them to classical. This is documented in the OpenSSL man page; a test is pre-registered (I12 E3).
- *Prior art.* Anticipated (the draft, Cloudflare scanning, rustls/NSS/BoringSSL hints).
- *Experiment.* I12 E1-E3 (about 505k handshakes) and I13 E1-E4.

**5. Certificate compression and chain trimming (I18, I19).**
- *Mechanism.* RFC 8879 compression with a cache (note nginx turned it **off by default** in July 2025); ECDSA chains; Trust Anchor IDs intermediate elision; MTC and abridged certs for the ML-DSA era; Ed25519 raw public keys in closed meshes.
- *Evidence.*
  - On real chains the p50 drops 4,032 → 3,243 B (RFC 8879) and → 1,060 B (abridge draft). These are differences between percentiles, not per-chain savings.
  - Only Ed25519 RPK brings a hybrid server flight back to one segment (about 1,416 B, derived). A P-256 RPK stays at about 1,470 B, 2 segments: **the ciphertext floor**.
- *Honest limit.* Cutting segments cuts loss *exposure* but **not the tail penalty**: every flight has exactly one last segment. This is hygiene, not a tail fix.
- *Experiment.* sweep-certcomp (about 80k); CHAIN-ZERO (about 340k).

**6. HTTP/3 steering, only after the partial-ClientHello ACK is verified (I45 + I43).**
- *Mechanism.* Step one: the server must ACK every Initial of an incomplete ClientHello immediately (upstream quiche `MaybeAckInitialPacket`). Only then publish HTTPS RR `alpn="h3,h2"` / Alt-Svc. Optionally seed the server and client initial RTT from history, clamped.
- *Evidence (all derived).* ClientHello tail loss costs about 3R on RFC clients (60 ms at 20 ms RTT vs TCP's 250 ms) and about 2R on Chrome, **if** the server ACKs. If the server withholds the ACK, a cold RFC client waits about 1 s, which is **4x worse than TCP**. The anecdotal evidence (ngtcp2 #1994) turned out to be mostly a client bug and is disputed.
- *Prior art.* The broad claim that QUIC softens the PQ penalty under loss is published (Montenegro et al., Computer Networks 2026; abstract only read). ReACKed QUICer (IMC 2024) measured instant ACK behaviour and found it can raise latency at low RTT when the rest of the server flight is lost, unless the server has an RTT seed.
- *Risk.* Chrome races TCP immediately on new networks, so TCP may still win and still pay the TCP penalty.
- *Experiment.* PREREG quic-steer (about 75k) plus a realnet probe of which H3 servers ACK a partial PQ ClientHello. That probe would be the first such population measurement.

### Tier 2: client libraries and operating systems

**7. PQ-inherited resumption, "PQIR" (I09, I10).**
- *Mechanism.* When the ticket came from a hybrid handshake, resume with psk_dhe_ke and an **X25519-only** share, and **leave the hybrid group out of supported_groups**. If it stays in, Go, rustls and OpenSSL-3.5 servers HRR (verified in source; Meta reports the same trap). If the PSK is rejected, abort and reconnect with the full hybrid hello; 0-RTT can stay.
- *Evidence.*
  - Resumed hybrid hello about 1.9-2.05 KB (2 segments) → about 0.7-0.87 KB (1 segment).
  - Fits a TFO SYN again, which saves a full RTT per TFO resumption (derived; Meta confirmed the regression but gave no number).
  - Under loss alone it is **worse than ack_hold2 at 20 ms RTT** unless paired with tail_guard.
- *Security.* Harvest-now-decrypt-later protection is kept through the PSK. PQ forward secrecy is lost against a STEK compromise, so rotate STEKs at least daily and delete old ones. FIPS/CNSA "PQ on every connection" policies may not accept it (unverified); secp256r1 is the FIPS-friendly small share.
- *Prior art.* Partly anticipated (RFC 8773 rationale, the zero-rs issue, HQRT).
- *Experiment.* sweep-pqir.yaml (about 100k, including the first TFO measurement).
- *Pitch:* "Coming back to a site, reuse the quantum-safe secret from last time and send a tiny key, so the hello fits in one packet again."

**8. MSS-budgeted lean ClientHello for SDKs and meshes (I14).**
- *Mechanism.* If the hello exceeds `tcpi_snd_mss`, apply gated trims (empty legacy session ID; drop the standalone X25519 share only with a cached or DNS signal; pure ML-KEM only by policy). Apply all of them or none. Never trim GREASE or ECH.
- *Reach.* SDK hellos of 1,372-1,440 B fit. **Browsers (1.7-2.1 KB) do not.**
- *Experiment.* It directly tests the one-segment reversal: at 1,448 B vs 1,449 B, one extra byte flips the segment count. Predicted: 2 segments cost about +68 / +251 ms per event on stock servers, but 1 segment is **worse** on ack_hold2 servers at 20 ms RTT (about −128p).

**9. Handshake-scoped client timer (I26, I27).**
- *Mechanism.* A cgroup sockops program lowers `TCP_BPF_RTO_MIN` to 2-8 ms only after a prompt partial ACK, and restores it before the next transmit (I26). Or it is set after connect and restored on first server bytes (I27). Requires Linux ≥ 6.6, where the PTO reads the per-socket floor live.
- *Evidence.* Matches the measured `tlp_floor_c` arm: 269 → 101 ms (RTT 20) and 436 → 339 ms (RTT 100). The reviewer-corrected RTO formula (RTO = S + max(2S, 200 ms)) predicts the saving is *smallest* near 100 ms RTT and **grows** again above it (about −190 ms at 200 ms RTT).
- *Important.* Installing it before the SYN and restoring it afterwards does **not** restore the RTO: rttvar stays frozen low for the whole connection (kernel source). Only the late install is truly handshake-scoped.
- *Prior art.* Anticipated: RFC 9002 §6.2.1 already zeroes max_ack_delay for the QUIC handshake; `TCP_RTO_MIN_US` and the sysctl exist.

**10. QUIC client recovery (I42, I43, I40).**
- *Mechanism.*
  - A: on a partial Initial ACK, retransmit the missing CRYPTO at about 1.125R, once per connection. Costs no bytes in the common case.
  - Seed the PTO from a cached RTT.
  - Optional, gated: 2-of-3 CRYPTO striping (any two Initials rebuild the hello), derived 33x fewer first-flight failures at 2% i.i.d. loss. gQUIC's removed FEC (SIGCOMM 2017) suggests real bursty loss shrinks this a lot. Striping also defeats SNI-splitting anti-censorship unless ECH is used.
- *Experiment.* Needs the quinn harness first.

### Tier 3: kernel patches and standards (longer horizon)

| Idea | Mechanism | Evidence | Status / risk |
|---|---|---|---|
| I28 / I29 | Zero or tiny TLP allowance during the handshake (gated on a prompt partial ACK; optional learned per-destination delay) | derived about −180 ms at 20 ms RTT, about −90 ms at 100 ms | RFC 8985 allows it (MAY); B variant breaks a SHOULD; uncompiled |
| I30 | Burst-aware RACK: tail of a small app-limited TSO burst counts as lost once the head is promptly ACKed | projected about 29 / 130 ms (same path as head loss) | mutually exclusive with ack_hold2; departs from RFC 8985 pseudocode |
| I23 | Whole-flight probe plus spaced second probe plus loss window 2 at the first RTO | forced double loss 292 → about 60-80 ms (derived) | deployed precedent: FreeBSD RACK tlp.limit=2, gQUIC handshake mode; breaks RFC 5681 LW=1 |
| I33 | ack_hold for N-segment messages and the client-side server-flight mirror | hold-all about 44 / 210; penultimate-only about 60 / 300 (corrected) | the ML-KEM-768 hello is only 2 segments, so the gain is mostly for ML-DSA mTLS |
| I34 | Client mirror of ack_hold for the server flight, enabled by deferring rustls's early CCS | predicted about 50 / 220 vs 246 / 406 | rustls-specific; needs CAP_BPF |
| I22 | Handshake-sized initcwnd: route ceiling plus BPF clamp-down | 0 ms for ML-KEM + classical chains (explicit null); about 0.8-1 RTT for ML-DSA chains | the naive BPF IW is undone by the slow-start-after-idle restart exactly in the loss case |
| I38 | Keep SACK under SYN cookies (tc-BPF ISN cookie, FreeBSD layout) | head loss predicted RTO vs 33 / 140 ms | the BPF cookie needs key rotation to block replay |
| I08 / I19 | AuthKEM, Merkle Tree Certificates | help only with ML-DSA chains (2.5-6 KB saved) | individual / WG drafts; WebPKI issuance missing |
| I06 | Semi-static server ML-KEM key replaces the ephemeral one | −1,088 B server flight; does **not** fix the browser ClientHello tail | weakens PQ forward secrecy; no published proof |

### Experimental / research-only (kept, low priority)
- **I24** tail duplication (about δ ms per event, but costs bytes on every handshake; a tc clone cannot isolate the tail under GSO).
- **I25** XOR parity for the first flight (needs both endpoints; Corrective/TCP-IR were never deployed).
- **I35** sub-millisecond pacing of the two hello segments (helps only burst-induced tail drops; interop risk with single-read servers).
- **I47** hedged second handshake (beats server fixes only on double loss).
- **I46** connection coalescing and Early Hints.
- **I49** cost model plus per-prefix break-even gating.
- **I50** real-internet censuses.
- **I15** routing-first extension order. This one is dual-use: it would also make SNI censorship more reliable, and closes a reported accidental PQ censorship bypass (Xetera; unverified).

---

## 4. Ideas that work inside ML-KEM, and their FIPS 203 status

| Idea | What it does | Bytes saved | FIPS 203 / policy status | Verdict |
|---|---|---|---|---|
| **I01** Lossless base-3329 packing of ek | 24 coefficients per 281-bit group; `ek` = 1,156 B | **28 B max** on ek (24 B with uint64-friendly groups of 4); about 1.2 B on the ciphertext in theory, 0 in practice | Module untouched; canonical ek rebuilt outside the module; §7.2 check must still run inside. Whether CMVP accepts this is **unverified**. Needs a new codepoint. | **Bounding result**: settles "can we fix it inside ML-KEM?" with *no*. Saves a segment only within 28 B of an MSS boundary; worse under ack_hold2 without a one-segment fix. Mechanism fully anticipated (mlkem768pack, Kemeleon draft). |
| **I02** Non-FIPS compressed variants (dt=11, Minal codes, failure-tolerant "noisy" KEM) | −96 to −384 B ek (the −384 B figure is unverified) | as stated | **Not FIPS 203**; new KEM. Failure-tolerant versions need strict single-use keys (failure-boosting attacks) and a client retry rule | Research appendix only. **Dominated by FIPS ML-KEM-512** on bytes. Round-1 Kyber's t compression was removed because the security proof did not cover it. |
| **I03** ML-KEM-512 only when the path MSS forces it | −384 B hello, −320 B server flight | as stated | FIPS 203 allows 512 (Category 1). Hybrid 512 codepoints are Recommended=N, individual draft. The "FIPS 203 recommends 768 as default" wording is unverified | Downgrade can be forced via unauthenticated MSS. Under ack_hold2 the mean-latency gain **reverses**. Useful only for closed ecosystems and the split-hello middlebox problem. |
| **I04** ek by reference (32 B hash) for repeat connections | hello → about 565 B | 1,152 B | Fresh-randomness Encaps is compliant; the reused dk is a static key (SP 800-227 wording unverified). **Violates RFC 9846 §4.3.8 MUST NOT reuse key shares** | Closed ecosystems only; break-even needs a cache hit rate of about 97%. |
| **I05** One-time pre-key delivered inside the previous connection | resumption hello is 1 segment | 1,184 B from the critical path | Unmodified KeyGen/Encaps/Decaps, used once; stored-key consistency language unverified | Adds PQ forward secrecy to resumption over PQIR; server state plus DoS cost. |
| **I06** Semi-static server ek (pre-distributed) | server flight −1,088 B | as stated | Static dk is a long-lived CSP; input check on the DNS-supplied ek required | Weakens PQ forward secrecy; predicted to barely help loss latency. |
| **I07** Key-share deduplication / alias groups | −36 B (useless) or −1,183 B when hedging pure + hybrid | as stated | Unchanged KEM | Minor/negative result; no mainstream client hedges. |
| **I08** AuthKEM (ML-KEM leaf key instead of signature) | −2.5 to −6 KB only with ML-DSA chains | as stated | Static decapsulation oracle; new key schedule needs validation | ML-DSA era only. |
| **I09 / I10 / I11** Resumption without an ML-KEM share; deferred PQ via Extended Key Update | resumed hello 1 segment | 1,184 B | ML-KEM unchanged, but **the resumed connection runs no ML-KEM**, which "PQ on every connection" policies may reject (unverified) | I09 / I10 recommended (Tier 2). I11's EKU route conflicts with the EKU draft §4/§8; first-visit variant rejected. |

**Conclusion for section 4.** Lossless re-encoding inside FIPS 203 caps at 28 B. Every larger saving comes from one of these:
- a different parameter set (512);
- a non-FIPS scheme;
- key reuse or caching, which RFC 9846 now forbids for key shares, or which turns into static-key management;
- moving the key off the critical path (resumption, pre-keys).

None of these fixes the timer penalty on a lost last segment. The hybrid construction itself is reportedly FIPS-approvable under SP 800-56Cr2 because the ML-KEM secret comes first (draft-ietf-tls-ecdhe-mlkem §5, per reviewer; re-verify).

---

## 5. Ideas or variants rejected by adversarial review (none silently dropped)

| Rejected item | From | Why |
|---|---|---|
| Reordering ClientHello bytes so the tail holds only padding/GREASE | dedup of I24 | The server needs the whole record anyway, so TCP behaviour does not change |
| Full-segment duplication of the ClientHello | INFRA-WIDE-FIX C7 | Costs about 1,448 B per flight; I24 keeps only small or cancellable duplication |
| One long-lived ML-KEM ek reused across servers, referenced by hash | I04 dedup | Loses forward secrecy and enables cross-site tracking |
| Classical-only ClientHello, or removing PQ groups because of an unauthenticated DNS hint | I12 dedup | Harvest-now-decrypt-later downgrade; PQ groups must stay listed |
| Relaxing QUIC's 3x limit or the 1,200 B Initial padding | I41 | Turns servers into reflection amplifiers |
| Global initcwnd ≥ 30 | I22 dedup | Burst-loss and unsolicited-burst risk; only per-connection, flight-sized IW kept |
| Lossy ML-KEM compression kept under the ML-KEM name | I02 dedup | Not ML-KEM; raises the decryption-failure rate |
| Seed-only or rho-only encapsulation keys | I01 | Mathematically impossible: t = A·s + e depends on the secret |
| Porting ack_hold2 unchanged to QUIC | I43 | Withholding the ACK leaves the client on a PTO of about 1 s |
| `TCP_MAXSEG` after connect, or a "handshake-only MSS cap" | I17, I37 | Has no effect after setup; a raised cap cannot be lowered again, and a lower one splits minimal hellos |
| psk_ke resumption (no key share) | I09, I10 | Loses forward secrecy; BoringSSL, Go and rustls refuse it |
| First-visit X25519 handshake then PQ via EKU (I11 variant b) | I11 | The first request carrying credentials is HNDL-exposed |
| I11 core latency claim | I11 (technical review **refuted**) | A lost one-segment hello is itself a packets_out==1 tail, so the saving is about p·1.25 RTT, not p·250 ms; worse than ack_hold2 at 20 ms RTT |
| "Fit the QUIC ServerHello in one datagram" on its own | I44 (technical review **refuted** the original) | One lost datagram then leaves the server with no RTT sample, costing about a 1 s PTO instead of about 1.1-3 RTT. Kept only when paired with an Initial PING or a duplicate |
| Fragmented-record trailer (I16) | I16 | Moves the tail without guarding it, so P(penalty) stays p; breaks ack_hold2's parser; about 7.6% of domains failed record fragmentation (UPB measurement) |
| ack_hold2 double-loss regression claim | I49 | False. ack_hold2 median 617 ms = base 619 ms; the 1,254 ms regression belonged to the old ack_hold |
| I04 variant (c): shared ek across Happy-Eyeballs races | I04 | Races happen before any server caches the key, so no bytes are saved |
| Pure ML-KEM-512 on the public internet | I03 | The floor must stay hybrid |
| Middlebox-compatibility CCS treated as "compat-mode position" justification | I48 | It is tolerated under RFC 8446 §5, not the placement Appendix D.4 specifies |

**Citation caveat, still open.** The following come from search summaries or memory and must be verified before the write-up: ePrint 2024/1243, TCHES 2025 figures, ePrint 2026/2201, arXiv 2612.10400 / 2612.12600 / 2604.24869, Huang MobiSys 2012 promotion delays, the SP 800-227 "static key" wording, and several kernel release claims (TCP_RTO_MIN_US release, TCP_BPF_IW version, Chromium 1,250 B Initial size, Chromium ConnectRetryInterval).

---

## 6. Open questions and the next three experiments

**Open questions**
1. How often do paths really lose the ClientHello or server-flight tail in the field, and how often is it a burst? Every per-handshake expected value above is illustrative until this is known (I49, I50).
2. Do Windows, macOS/iOS and Android clients have the same tail trap? XNU source suggests the PTO is not re-armed by a partial ACK (unverified on shipping releases). This rescales ack_hold2's real-world benefit (I50 census 5).
3. What share of real H3 servers ACK a partial PQ ClientHello immediately? This decides whether steering to HTTP/3 helps or hurts (I45).
4. How common are upstream-only PMTUD black holes for PQ hellos? Unmeasured anywhere (I36, I37).
5. Will CMVP and policy regimes accept ek transcoding, PSK-inherited PQ, or static server KEM keys? All unverified.

**Next three experiments.** All are pre-registered, use fixed cells with high n (the user asked for "a lot more data, non-variation"), and use fresh databases.

1. **Server-only complete package (I21 + I27 + ack_hold2), plus the real-network server-tail census (I50 census 1).**
   - Lab: arms base / tlp_floor_cs / coalesced trailer / eager trailer / lazy trailer / lazy+floor; forced srv_tail, tail+guard and guard-only cells; n = 100 per forced cell (42k) plus 3,000 per natural cell (120k).
   - Real network: n = 10 per arm per site on the top 1000 with an XDP ingress drop of the server Finished segment, validated against keylog-decrypted byte offsets.
   - This answers whether a server operator can fix both PQ tails without any client change.
2. **One-segment reversal test (I14 Experiment A + I09 PQIR + tail_guard).**
   - Sizes of 1,404 / 1,448 / 1,449 / 1,493 B at MSS 1448, against stock and ack_hold2 servers, at RTT 20 / 100; 400 reps per forced cell plus 2,000 per natural-loss cell (about 83k).
   - Then the PQIR resumption arms, including the first TFO measurement (about 100k).
   - This confirms or kills the central cross-cutting claim: segment count, not bytes, drives cost, and one segment needs a client-side timer fix.
3. **QUIC harness and steering precondition (I45 / I43 / I42).**
   - A quinn + rustls X25519MLKEM768 arm; eBPF Initial-datagram drops; server ACK vs WITHHOLD; client initial RTT 333 / 100 / seeded; RTT 20-200 ms; n = 400-1,000 per cell (about 75k).
   - Plus a realnet probe of which H3 servers ACK a partial PQ ClientHello.
   - Required before any QUIC recommendation ships. Every QUIC number in this document is currently derived only.

*Prerequisite costing nothing to run:* the I49 Part A cost model over the existing databases, about 4 days of analysis. It ranks all events by P(event) × excess, including the reviewer-corrected double-loss crossover (c* about 0.46 / 0.40 with base; about 0.13 / 0.25 once ack_hold2 is deployed). That means bursty double loss becomes the main remaining ClientHello cost after ack_hold2.

---
*FIPS 203: none of the Tier 1-2 fixes touch ML-KEM keys, encodings or parameters. They are transport, record-layout, PKI or deployment changes.*
