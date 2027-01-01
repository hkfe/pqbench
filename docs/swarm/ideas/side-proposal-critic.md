COMPLETENESS CRITIQUE: SIDE-PROPOSAL-MLKEM-BOTTLENECKS draft
(checked against /Users/helios/stripe-project/pqbench/docs/swarm/*.md and docs/interop/run-2026-12-09/e2e.md)

A. CONTRADICTIONS WITH PQBENCH RESULTS
1. The Tier 1 #1 risk says "ack_hold2 double-loss non-inferiority test failed (H2) at small n". That is out of date. RESULTS-DOUBLE-LOSS.md later ran a targeted test: ack_hold2 PASSes against ack_hold (293 vs 742 ms; 615 vs 1,264 ms) and "behaves like base" (never withholds, 1 RTO). ACKHOLD-REGRESSION.md shows 617 vs base 619 ms. Section 5 of the draft already says this. Fix: state that H2 (non-inferiority vs base) failed for lack of events and was then settled by RESULTS-DOUBLE-LOSS.md. Do not keep both versions.
2. The Azure claim (387 -> 182 ms at 88 ms RTT) has no source doc in the repo. A grep finds no 387/182 ack_hold2 result. REALNET-MEASUREMENT.md:55 and HANDOFF-DEVBOX.md:15 still say "ack_hold2 was not deployed on any real server". Either add the results doc and update those two files, or mark the claim as unverified.
3. The one-segment reversal is understated. The exec summary says one segment "can be worse at low RTT". The draft's own numbers say it is worse at both RTTs: one segment costs 227/307 ms, against 44/210 ms for a two-segment hello on an ack_hold2 server. I14 says only "worse at 20 ms". Reconcile. Also separate per-event cost from per-handshake cost: two segments carry about 2p exposure and one segment about p. Under a per-packet loss model on stock servers, two segments cost about p·(29+247) and one segment about p·227. So shrinking helps a little on stock servers, which is the opposite sign of the headline.
4. The baselines don't match. B2 uses 247/408 ms (forced, INFRA-WIDE-FIX). The I26/I27 evidence uses 269 -> 101 and 436 -> 339 ms (PILOT-WAVE2). Say which run and which metric (excess vs total, forced vs natural) each number comes from.
5. Real-site numbers: the draft uses 96.8%. REALNET-MEASUREMENT.md shows a 95.4% quick-ACK rate (658 sites) and 379/690 sites behind CDNs. Give the numerator and denominator for 96.8%, and whether the base is the top 1000, the PQ-capable sites or the analysable sites.
6. The idea list marks all 50 ideas survives=true. Section 5 rejects I16 outright and refutes the core claim of I11. Either mark them as not surviving or call them "survives as variant X".
7. REALNET-MEASUREMENT.md:60 records that the client is Linux only and that per DESIGN notes Apple does not re-arm the timer on the partial ACK. This cuts the real-world benefit of the headline. It belongs in the executive summary, not only in open question 2.

B. BOTTLENECKS MISSING OR UNDER-COVERED
- DTLS 1.3 (RFC 9147): handshake fragmentation, a 1 s initial retransmit timer and no SACK/RACK. WebRTC and IoT use it, and the PQ ClientHello forces fragmentation. It is not mentioned at all.
- Other ML-KEM carriers: IKEv2 (RFC 9370 / RFC 7383 fragmentation), SSH (mlkem768x25519 KEX) and HPKE/ECH. A one-line scope statement is needed if they are excluded.
- ECH with a PQ inner ClientHello: outer/inner size, whether the inner share is compressed via ech_outer_extensions, and GREASE-ECH padding pushing hellos past 2 segments (browsers at 1.7-2.1 KB are already near 2 x 1188 = 2,376 B with the I17 cap). B16/I15 touch on this but there is no size row.
- The client's second flight (client Finished plus the first request): is a lost tail there another packets_out==1 event? And mTLS client certificate flights with a PQ certificate. I33 says "mostly ML-DSA mTLS" but there is no row in the map.
- SYN/SYN-ACK timers (INFRA-WIDE-FIX C5, about 1 s): these are not PQ-specific, but the edge package depends on them. Say why they are excluded.
- I20 (KEM-first, segment-aligned server flight) and I32 (radio-promotion RTT seeding) are in the idea list but appear in neither the map nor any tier. I31 and I36 appear only in the map.
- Loss model: the claim "which packet, not how many bytes" assumes per-packet i.i.d. loss. Byte-dependent loss (wireless BER, policers, token buckets) and burst correlation change the answer. The measurement is deferred to Experiment 2, so the exec-summary claim is currently derived, not measured.
- Receive-side effects: servers that do one read() or parse on the first segment (I35 mentions this), and TLS stacks that time out on partial records.

C. INSIDE-ML-KEM COVERAGE GAPS
- Non-FIPS alternative KEMs with cached static keys: for example Classic McEliece, whose ciphertext is about 100-200 B (verify exact sizes) paired with a pre-distributed server key as in I06. This is the only route to a tiny hello, so it belongs in section 4 as the non-FIPS bound, next to I02.
- X-Wing / other hybrid combiners: same bytes, but note it to close the "parameter/encoding" question.
- Ciphertext: the draft says "about 1.2 B theory, 0 in practice". Add the arithmetic (du=10, dv=4 are already lossy-compressed, so there is no lossless slack). The ek 28 B bound checks out: 768·log2(3329) ≈ 8,986 bits ≈ 1,124 B, plus 32 B rho = 1,156 B.
- Kemeleon is an obfuscation/uniform encoding. Calling it "fully anticipated" lossless packing needs a cite showing its ek size. It may be larger, not smaller.
- The FIPS-approvability note (ML-KEM secret first, SP 800-56Cr2) applies to X25519MLKEM768 only. Its ordering may differ for SecP256r1MLKEM768, which the draft recommends as the "FIPS-friendly small share". Check that.

D. CITATIONS TO VERIFY OR SOFTEN (not yet checked by anyone)
- Traefik CVE-2026-32305 (the mTLS-bypass framing is load-bearing).
- RFC 9846 §4.3.8 "MUST NOT reuse key shares": confirm the RFC number (8446bis?) and section. The reuse prohibition may instead come from draft-ietf-tls-mlkem / draft-ietf-tls-hybrid-design.
- draft-ietf-tls-key-share-prediction-05 and SvcParamKey 9: check the codepoint.
- "Meta 2024" TFO/PQ regression, nginx certificate compression off by default (July 2025), Cloudflare HRR 52% -> 3.7%, UPB 7.6% fragmentation failure, Netli US7607062, Montenegro et al. 2026 (abstract only), FreeBSD RACK tlp.limit=2, and the Xetera censorship bypass.
- Kernel version claims: TCP_BPF_RTO_MIN availability, "≥6.6 PTO reads the per-socket floor live", TCP_RTO_MIN_US release, TCP_BPF_IW. Give commit hashes.
- The OpenSSL single-tuple downgrade claim rests on man-page wording only. Keep it labelled "pre-registered, untested" in the summary as well.

E. OVERCLAIMED NOVELTY
- "The first such population measurement" of H3 servers ACKing a partial PQ ClientHello: ReACKed QUICer (IMC 2024) already measured instant-ACK behaviour in the wild. Narrow the claim to "partial-ClientHello with PQ".
- "First TFO measurement" of PQ resumption: needs a literature check.
- "Fix every packet bottleneck" (title): the fixes for B7 and B8 are PKI work, and for B13 and B15 deployment hygiene. Several are "mostly anticipated". Retitle as a map plus ranked mitigations.
- 49 of 50 ideas are "partly anticipated". The exec summary should say plainly that the contribution is the integration, the measurements and the negative results, not new mechanisms.

F. EXPERIMENT-PLAN FIT WITH THE USER REQUEST
- The user asked to "start building, test 1, but a lot more data (non-variation)". HANDOFF-DEVBOX.md "Test 1" is ack_hold2 on a real server over a real path. The draft's Next Experiment 1 is a new 6-arm server-tail package with many cells. That adds variation rather than replicating Test 1 at fixed cells with large n. Add, or put first, a high-n fixed-cell replication of Test 1 (ack_hold2 vs base, one RTT, forced tail plus natural loss, a pre-registered population-mean H3). That closes the gap HANDOFF-DEVBOX names: no population-mean benefit has ever passed.
- Experiment 1's realnet arm (an XDP drop of the server Finished on the top 1000 sites, n=10 per arm per site) adds load to third-party servers. Note the ethics/rate-limit policy used by the existing realnet prereg.
- Interop risk for tail_guard / CCS variants: e2e.md shows many server columns failing for base and guard alike. Cite it as evidence that the guard adds no failures, and state which servers reject it.