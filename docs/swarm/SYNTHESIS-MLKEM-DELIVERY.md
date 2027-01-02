# Synthesis: what actually helps ML-KEM-768 packet delivery

**Method.** A swarm found 522 ideas, merged into 315 mechanisms. 65 of those were checked, 29 of them twice by Codex skeptics and 36 of them once by Claude. I had the full Claude verdicts for 18 of the 36. For the other 18 I only have the original claims, so I treat them as unchecked. "Credited" means the ms per connection that survived skepticism, and 0 means "no population saving could be supported". It does not mean "the idea fails". Most credits below are my estimates, built from assumed fractions, and I say so where it matters.

## Plain-English summary (for presenting)

- **The cost of ML-KEM-768 today is small on average.** It adds about 2.3 KB to a handshake and pushes the ClientHello into 2 TCP segments (2 QUIC Initials). Across all connections the extra cost is about 1 to 3 ms (an estimate, not a measurement).
- **The scary cost is a rare event.** If the second ClientHello segment is lost, Linux waits about 250 ms at a 20 ms RTT. 96.8% of the top 1000 sites are exposed to this, but the loss itself only happens to about 1 to 2% of connections.
- **Our two fixes cure that rare event.** `ack_hold2` saved about 202 ms per event on a real Azure server (479 to 277 ms median, 10,000 connections, all pre-registered checks passed). `srv_trailer` cut a lost server-flight tail from 245 to 29 ms at RTT 20.
- **Honest limit: neither fix moves the average.** The 2,015,104-handshake test found the mean change was +0.5 ms (upper bound +2.3 ms). They help the tail (p99) and the unlucky user, not the typical connection.
- **The big all-connection cost is in the future, not today.** Post-quantum certificates (ML-DSA) can make the server's first flight 15 to 20 KB. That crosses TCP's initial window (10 segments, about 14.5 KB) and QUIC's 3x anti-amplification limit, which costs one extra round trip on many new connections. The research map estimates about 30 to 35 ms mean for that scenario. This is a model, not a measurement, and no such certificates exist on the public web yet.
- **Most clever ideas are already known.** Certificate compression, intermediate elision, cached certificates and Merkle Tree Certificates (MTC) are all in standards drafts or browser plans. Chrome is steering towards MTC, which may shrink the problem by design.
- **The numbers skeptics were right to be strict.** Nearly every claimed "mean saving" multiplied guessed fractions such as "20% of clients". Re-checked, the credited figures fall to about 0 to 7 ms, and only in the future-certificate world.
- **What we can add is measurement.** We can measure where the cliffs are (initial window, amplification limit, loss) and show which combination of fixes wins. That is more defensible than claiming one new trick.

## Ranked table of the most credible fixes

The Codex credit column shows the two-skeptic result. Credits are ms of mean per connection across a realistic population. "Today" means ML-KEM key exchange with classical certificates.

| Rank | Fix (cluster IDs) | Claimed mean ms | Credited mean ms | Conditional saving | Who deploys | Prior art | Novelty | Lab-testable? |
|---|---|---|---|---|---|---|---|---|
| 1 | Fit the certificate flight into the initial window: per-route `initcwnd`, flight-sized window, Careful Resume style reuse (C03-17, C00-14, C06-11, C00-30) | 28, 15.5, 5.4, 10.4 | Codex 0; Claude 2 for C00-30 (future only) | One RTT (20 to 100 ms) when a flight above about 14.5 KB is brought under the window. About 0 today. | Server operator or CDN (sysctl, `ip route`, eBPF) | RFC 6928, RFC 9040, per-route initcwnd, draft-ietf-tsvwg-careful-resume, BBR pacing | Known | Yes (running now) |
| 2 | Merkle Tree Certificates, landmark-relative (C00-27, C07-3, C05-28, C01-33, C06-41) | 13.5, 13.6, 18, 28, 23 | C00-27 7, C07-3 4; others 0 | Authentication data falls to about 0.7 KB, so the flight fits; one RTT on about 15 to 35% of future connections | CAs, browsers, CDNs (IETF PLANTS) | MTC draft; Chrome MTC-only root store plan (Q3 2027); Cloudflare experiment | Known. Only the joint budget with preconnect (C07-3) is possibly new. | Partly (size fixtures only) |
| 3 | Shrink the chain: intermediate elision, cached or dictionary certificates (C00-26, C01-35, C05-27, C06-8, C01-34) | 12, 8.1, 14.4, 8.7, 21 | C00-26 2, C01-35 2.5, C05-27 2.5, C06-8 2; C01-34 0 | About 5.5 KB saved, and one RTT if it crosses a threshold | Browsers and CAs | RFC 7924, RFC 8879, cert-abridge, trust-anchor-ids, Firefox preload | Known | Yes (transport effect) |
| 4 | Send the missing classical share, or predict the share, to avoid HelloRetryRequest (C01-4, C01-3, C02-17, C04-13) | 12, 24, 24, 19 | C01-4 0.6; others 0 | One RTT, but only for hybrid-only clients meeting non-PQ servers | Client stacks | Browsers and OpenSSL 3.5 already send both shares | Known | Yes |
| 5 | QUIC startup: extra or paced Initials, received-credit-aware sizing (C04-5, C03-40, C03-31, C02-23, C06-10) | 7.7, 5.8, 26.6, 21.7, 17.9 | C04-5 0.5; C06-10 0.01; others 0 | About one RTT on the few QUIC handshakes whose flight is 7 to 14 KB. C06-10 is a Quinn main-branch bug only. | QUIC stack authors | Quinn issue 3137; RFC 9000 s8.1 | Known. C02-23 is self-labelled "possibly new" but credited 0. | Yes |
| 6 | Early Hints and preconnect to hide setup (C01-26, C06-38) | 10, 22.8 | C01-26 1; C06-38 0 | Hides setup behind server think time. Saves no bytes or packets. | Web servers and CDNs | RFC 8297, Chrome 103, Shopify | Known | Partly |
| 7 | Shaped fair queueing at the bottleneck (C06-19, C06-23, C04-8) | 9.7, 8, 5 | C06-19 0.3; C06-23 0.05; C04-8 0 | 100s of ms while the link is self-congested, but not PQ-specific | ISP, home router | RFC 8290, CAKE, cake-autorate | Known | Yes (generic) |
| 8 | **Ours:** `ack_hold2` and `srv_trailer` | n/a | **Mean about 0** (+0.5 ms, upper bound +2.3 ms) | About 200 ms per event | Server side (`tc`/eBPF, TLS library) | Partly known (see PRIOR-ART-FINDING) | Student's own | Done |
| 9 | IKEv2, IoT radio and BLE ideas (C06-1, C06-6, C06-9, C05-38, C05-42, C05-39 and similar) | 2 to 125,042 | 0 to 3 (IKE only); 0 for TLS and QUIC | Real in their niche | VPN or IoT operators | RFC 7383, draft-smyslov fragm-large-msg, RFC 8931 | Mostly known | Off-target |

Reading the table:

- **No fix is credited more than about 7 ms mean, and none of those 7 ms applies today.**
- **Rows 1 to 3 are one family.** They all attack the same future cliff, the oversized server flight, and their savings overlap. Do not add them up.
- **Row 1 also covers the "flight fit" idea.** Its best-supported form is sizing the initial window to the flight.

## The 3 to 5 best next experiments

All run in the Azure devbox (netns, netem, `tc`, eBPF, pqbench Rust client and server).

**E1. Initcwnd-fit for ML-DSA certificate flights (already running).**

- **Hypothesis:** a server flight above about 14.5 KB costs one extra RTT on TCP, and raising the window for that flight removes it.
- **Arms:** `initcwnd` 10 vs 32, with synthetic flights of 6.6, 11 and 17 KB, plus a "per-flight sized" arm.
- **Conditions:** RTT 20, 50 and 100 ms; with and without loss.
- **Metric:** mean and p99 handshake time, plus packets per connection.
- **Expected effect:** about 1 RTT saved only where the flight crosses 14.5 KB. This is the best chance to show a population-mean effect, but only in a future-certificate scenario.

**E2. QUIC amplification cliff with PQ ClientHellos.**

- **Hypothesis:** with a 2-Initial client (about 7.2 KB credit), a server flight of 7 to 14 KB stalls one RTT. A third Initial (about 10.8 KB credit) or a smaller flight removes the stall (C04-5, C03-40).
- **Arms:** 1, 2 and 3 client Initials; flights of 4, 8, 12 and 17 KB; with and without a token.
- **Metric:** time to handshake complete, uplink bytes.
- **Expected effect:** about 1 RTT on the band of flights between about 7 and 14 KB. The 14.7 KB QUIC initial window makes a 4th Initial nearly useless.
- **Caveat:** it needs a modifiable QUIC stack (quiche, ngtcp2 or quinn).

**E3. Does the tail-loss fix still pay off when the flight gets bigger?** (Could move the mean.)

- **Hypothesis:** with a 12-segment server flight instead of 4, a server-flight tail loss happens to a larger share of connections. So `srv_trailer` and `ack_hold2` might move the population mean in the certificate era, even though they do not today.
- **Arms:** base, `ack_hold2`, `srv_trailer` and both, crossed with flight size 5, 11 and 17 KB.
- **Conditions:** Gilbert-Elliott loss 2% and 5%, RTT 20 and 100 ms.
- **Metric:** population mean excess, same frozen analysis as the earlier population test.
- **Expected effect:** this is my hypothesis. If the tail-event share rises from 1 to 2% to 3 to 6%, a 200 ms saving becomes about 6 to 12 ms of mean. It has not been measured, so treat it as a pre-registration candidate.

**E4. Combined flight-budget sweep.**

- **Hypothesis:** the best defence for the certificate era is a combination, for example compression plus elision plus initcwnd, and their savings do not add up.
- **Arms:** full ML-DSA-65 chain; RFC 8879 compressed; intermediate elided; MTC-sized (about 0.7 KB); each with `initcwnd` 10 and 32, on TCP and QUIC.
- **Metric:** mean handshake time, with every arm drawn from one stated size distribution.
- **Expected effect:** MTC-sized flights should show no cliff, so mean gains are largest for big chains at small windows. Label fixtures clearly as synthetic, not real MTC.

**E5. Balanced ClientHello segments under FQ-CoDel (cheap, possibly new).**

- **Hypothesis:** splitting 1448+302 B as 875+875 B can leave positive scheduler credit so the second segment is not delayed behind other flows (C00-8, C03-28, C07-14).
- **Arms:** 1448+302 vs 875+875 B; fq_codel loaded with competing bulk flows vs idle.
- **Metric:** ClientHello-to-ServerHello time, p50 and p95.
- **Expected effect:** unknown. It may be 0, and that is also a publishable answer. If it is real, it affects every connection through a loaded queue.

Lower priority and not recommended: the IKE timer and fragment ideas, and IoT radio work. They are off-target for TLS and QUIC and credit 0 ms to this project's population.

## Possibly-new ideas worth mentioning to judges (with caveats)

"Possibly new" is the swarm's own label from a limited prior-art search, not a confirmed novelty claim. Say "we did not find prior art" and not "nobody has done this".

- **Balanced ClientHello segments for scheduler credit (C00-8, C03-28, C07-14).** Changes packet boundaries, not TLS bytes. Caveat: the FQ-CoDel mechanism is only a diagnostic hypothesis, and the student's own finding is that merely shrinking the second segment did not help on its own.
- **Copy the ServerHello tail into QUIC padding (C04-6).** A QUIC-side cousin of `srv_trailer` that adds zero wire bytes when padding already exists. Caveat: it is untested, and it applies only when padding is available.
- **Joint budget for MTC issuer state and origin preconnect (C07-3).** The MTC part is the draft's own design, and preconnect is standard. Only the joint allocation is new. It is unquantified and the two savings overlap.
- **Repair symbols for partial certificate prefetch (C07-22).** Claimed 2.8 ms and future only. It needs a new extension and has no real-server test.
- **Begin certificate verification before CertificateVerify arrives (C04-39), and overlap encapsulation with a still-arriving ClientHello (C04-38).** Both are CPU-side overlaps, not packet delivery. Unverified here.
- **Duplicate IKE's tiny final fragment (C06-9).** Standards-compliant under RFC 7383, but it is IKEv2-only and credits 0 ms for TLS. It is a curiosity, not a headline.

## How our two measured fixes fit the picture

- **What they are.** `ack_hold2` stops the server's early partial ACK, so the client's tail-loss probe fires sooner (about 202 ms saved per event). `srv_trailer` sends a tiny extra record so a lost server-flight tail is recovered by fast retransmit (about 217 ms saved at RTT 20, 277 ms at RTT 100). The client-only CCS sentinel is a related prototype.
- **What they prove.** They are real, repeatable per-event fixes with a clear mechanism, and they do not hurt the loss-free case (0.02 ms). This is strong tail evidence: the p99 is not worse, and per-cell p99 improved at 20 ms RTT and 2% loss.
- **What they do not prove.** They do not improve the mean. Q1 failed, and the mean under natural loss showed no reliable gain (`srv_trailer` at 2% GE loss: -10 ms and -7 ms, not significant). The event is about 1 to 2% of trials.
- **Where they sit in the ranking.** They are the only fixes here with a full pre-registered measurement. But the swarm's conclusion is that the mean is won elsewhere: in the flight-size cliff of the certificate era. Our fixes belong on the tail axis, and E3 tests whether bigger flights make them matter more.
- **A good closing frame for judges.** "We found and fixed a real 250 ms stall that hits a small share of connections, and we measured that honestly. Then we searched 315 other ideas, and found that the largest average cost is a future one, so we are measuring that cliff next."

**Sources.** Project results: `RESULTS-DEVBOX-POPULATION.md`, `RESULTS-SRV-TRAILER.md`, `RESULTS-DEVBOX-REALSERVER-REPLICATION.md`, `codex-swarm/README.md` (all under `/Users/helios/stripe-project/pqbench/docs/swarm/`). Skeptic verdicts: `/Users/helios/.claude/jobs/c7f094be/tmp/cx/claude_args.json` and the Claude checks quoted in the task.