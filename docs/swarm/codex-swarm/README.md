# Codex research swarm: packet delivery of ML-KEM-768 (2 January 2027)

A swarm of Codex agents (model gpt-6-astra, reasoning effort ultra, live web search) searched papers, standards drafts and industry data for ways to optimise the delivery of ML-KEM-768 handshakes, scoring every idea by its **expected mean saving per connection** (fraction of real connections affected multiplied by the time saved when affected). The goal was fixes that help most connections, after the pre-registered population test showed that ack_hold2 saves about 200 ms per event but does not move the mean, because the event hits only 1-2% of connections.

## What ran

- **Research:** 108 agents, 36 areas x 3 angles (scour the literature, practical engineering, out-of-the-box). All 108 finished. **522 ideas.** Novelty as self-reported: 249 known, 237 partly known, 36 possibly new.
- **Merging:** 8 agents clustered the ideas into **315 distinct mechanisms**.
- **Adversarial checks:** 65 clusters were selected (top 60 by claimed mean saving plus possibly-new ones). Each was meant to get two skeptics (numbers; prior art and safety). 29 received both, 5 received one and 31 received none, because both Codex accounts hit their usage limits part-way. The experiment-design and synthesis stages did not run.

## The main finding

The numbers skeptic rejected **every** claimed population-mean saving it examined. In almost every case it did not say the mechanism fails; it said the decisive number (what fraction of real connections would benefit) cannot be supported from public data, so no mean saving can honestly be credited. The conditional arithmetic (the saving when a connection is affected) usually survived.

Read together with the partial Claude research map, the honest picture is:

1. **Today** (ML-KEM key exchange only), the costs that hit every connection are small: extra bytes, a second QUIC Initial packet, occasional HelloRetryRequest round trips. Estimates are around 1-3 ms mean. The large costs are rare events (losses), which is what ack_hold2 and the server-flight trailer target.
2. **Tomorrow**, post-quantum certificates (ML-DSA chains) push the server's first flight past TCP's initial congestion window (IW10) and QUIC's 3x anti-amplification limit. That adds a full round trip to most new connections, which is the largest all-connection cost found. Fixes (right-sizing the initial window per flight, Merkle Tree Certificates, intermediate elision, certificate compression) are mostly known; measuring them together with the student's fixes is the open experiment.

## Clusters that survived checking, by the claimed mean

Claims below are the research agents' own estimates. 'Credited mean' is the lower of the skeptics' corrected estimates; 0 means no population saving could be supported, not that the mechanism fails.

| Cluster | Idea | Claimed mean (ms) | Credited mean (ms) | Checks | Novelty |
|---|---|---|---|---|---|
| C05-42 | Carry handshakes over an already-present BLE relay instead of LoRa | (IoT radio case, not comparable) | 0.0 | 2 | partly-known |
| C05-39 | Reserve bounded TSCH capacity for handshake bursts | 2040.0 | 0.0 | 2 | known |
| C05-40 | Omit the first hybrid share when a cookie exchange is unavoidable | 1500.0 | 0.0 | 2 | partly-known |
| C05-36 | Retain valid DTLS associations across sleep and address changes | 530.0 | 0.0 | 2 | known |
| C05-41 | Use BLE continuation events during handshake traffic | 250.0 | 0.0 | 2 | partly-known |
| C01-25 | Share persistent origin pools across workers and SDK components | 80.0 | 0.0 | 2 | known |
| C06-4 | Overlap ICE connectivity checks and PQ DTLS using SPED | 50.0 | 0.0 | 2 | Known. |
| C04-32 | Carry fresh inner TLS through an optimistic HTTP/3 TCP tunnel | 38.0 | 0.0 | 2 | Partly known. |
| C00-35 | Drain all ready ClientHello datagrams before blocking | 32.9 | 0.0 | 2 | partly-known;  |
| C05-43 | Overlap ICE checks and fragmented DTLS using SPED | 32.0 | 0.0 | 2 | known |
| C07-1 | Schedule complete fresh hybrid connections before demand or retirement | 31.2 | 0.0 | 2 | partly-known |
| C03-13 | Carry fresh inner TLS connections over a warm QUIC proxy transport | 31.0 | 0.0 | 2 | Partly known a |
| C01-33 | Keep MTCs small through fresh landmarks and renewal overlap | 28.1 | 0.0 | 2 | partly-known |
| C03-17 | Grant the smallest sufficient window for each certificate flight | 28.0 | 0.0 | 2 | Known larger-w |
| C03-31 | Prevent cold-start pacing from separating QUIC Initials | 26.6 | 0.0 | 2 | Known. |
| C06-7 | Retry libtelio’s PQ UDP stage without rebuilding its temporary WireGuard tunnel | 25.5 | 0.0 | 2 | Partly known. |
| C02-17 | Learn endpoint capabilities and send the correct first share | 24.1 | 0.0 | 2 | known |
| C01-3 | Predict the initial key share for origin connections | 24.1 | 0.0 | 2 | known |
| C04-28 | Discover HTTP/3 through HTTPS DNS records before connecting | 23.0 | 0.0 | 2 | Known. |
| C06-41 | Predistribute MTC landmarks for future PQ authentication | 22.9 | 0.0 | 2 | Known. |
| C06-38 | Start complete hybrid connections on earlier intent or Early Hints | 22.8 | 0.0 | 2 | Known. |
| C00-33 | Preserve QUIC token validation across workers and reloads | 22.5 | 0.0 | 2 | known |
| C02-23 | Reserve initial pacing credit for both ClientHello datagrams | 21.7 | 0.0 | 2 | possibly-new i |
| C01-34 | Negotiate constrained intermediate trust anchors | 21.0 | 0.0 | 2 | partly-known |
| C05-37 | Honor DTLS short-ACK deadlines in nonblocking event loops | 19.9 | 0.0 | 2 | known |
| C05-35 | Use negotiated BLE data lengths and appropriate application chunks | 19.7 | 0.0 | 2 | known |
| C04-13 | Avoid predictable HelloRetryRequests while retaining hybrid exchange | 19.3 | 0.0 | 2 | Known, with st |
| C05-28 | Maintain fresh authenticated MTC landmarks | 18.1 | 0.0 | 2 | known |
| C06-10 | Preserve two-datagram startup credit in affected Quinn builds | 17.9 | 17.9 | 1 | Known. |
| C00-14 | Choose a flight-sized initial window and verify startup pacing | 15.5 | 0.0 | 2 | known |
| C07-3 | Combine shared MTC issuer preparation with selective origin preconnection | 13.6 | 13.6 | 1 | possibly-new |
| C00-27 | Use landmark-relative MTCs within a complete-flight budget | 13.5 | 0.0 | 1 | partly-known |
| C00-26 | Negotiate intermediate elision where it crosses a transport boundary | 12.0 | 12.0 | 1 | known |

## Refuted as unsafe or non-working

| Cluster | Idea | Reason (skeptic verdict, shortened) |
|---|---|---|
| C00-30 | Conserve measured congestion credit across related connections | Refuted as a supported 10.368 ms population-mean claim, not as a physically impossible mechanism. corrected_mean_ms=0 is the evidence-credit score pending measurement, not a measur |

## Possibly-new ideas worth a look

- **Combine shared MTC issuer preparation with selective origin preconnection** (C07-3): Distribute authenticated MTC landmarks in the background, then allocate remaining preparation resources to selected origin handshakes. Current issuer state can benefit previously unvisited origins; stale state uses a valid standalone fallback. The draft's example replaces three 2,420 B authenticatio
- **Test a bounded startup allowance for the short second TCP segment** (C07-14): Trace whether a loaded scheduler rotates a new flow precisely after its full-size first segment. If reproduced, allow one already-queued tail of at most 512 B to finish the turn, deduct actual bytes and enforce a subscriber budget. Linux FQ-CoDel checks deficit before dequeue; Q+1 changes behavior o
- **Use partial certificate prefetch through negotiated repair symbols** (C07-22): Prefetch an immutable certificate object; negotiate its exact identity and retained symbols, then reconstruct it using cached data and repair symbols while preserving normal authentication. For a 12,307 B object represented by thirteen 1,000 B symbols, eight cached symbols plus five repairs suffice.
- **Balance ClientHello segment sizes to remain in one scheduler turn** (C00-8): Change client packetization so the first of two hello packets leaves positive scheduler credit, permitting the second dequeue before rotation. This changes packet boundaries rather than router credit. Preserve TLS bytes and verify actual wire segmentation; nominally saves zero bytes and packets.
- **Preserve an explicitly selected IW until the first payload** (C00-29): Prototype narrow preservation of an explicitly chosen startup window before local payload transmission, while retaining loss handling and ordinary post-data idle restart. Select after the relevant handshake configuration is known. Saves zero bytes or packets.
- **Refresh MTC landmarks without delaying ClientHello** (C00-31): Start an authenticated landmark refresh when stale state is detected; use it only if verification completes before ClientHello construction, otherwise immediately retain existing fallback. Roughly 4502 bytes are saved per rescued handshake, before charging update traffic.
- **Overlap backend setup with a deliberately short routing prefix** (C03-1): Incrementally parse routing fields from a short first segment, start a connection to an authorized backend, and forward TLS bytes only after complete validation. For a 1,750 B hello, use approximately 512+1,238 B instead of 1,448+302 B. Bytes/packets saved: zero.
- **Avoid handshake stalls at CPU-quota replenishment boundaries** (C03-20): Correlate handshake latency with cgroup throttling, then test shorter quota periods at equal average CPU allocation. Evaluate bounded accumulated burst allowance separately and suspend speculative work under pressure. Bytes/packets saved: zero directly.
- **Balance ClientHello segments to remain in one scheduling turn** (C03-28): Compare1,448+302 B with875+875 B without changing MSS, byte order or TLS content. A smaller first scheduler packet can leave positive FQ-CoDel deficit for the second dequeue. This also preserves A18_wild#1's alternative sender mechanism, whose primary queue-credit proposal is C03-22. Still two packe
- **Share large ECH configurations through small HTTPS aliases** (C05-5): For origins already sharing endpoint and ECH policy, point small AliasMode records at one cached ServiceMode RRset. Preserve the anonymity set and origin authentication. The constructed warm-target example reduces the authority response from 1314 to 71 B; the client-facing response may still contain
- **Budget speculative handshakes by expected upload and download bytes** (C05-29): Admit speculation using expected bidirectional handshake size, likely use and resumption state within existing partitions. Start demand immediately and defer low-value speculation before transmission. Suppressing two genuinely unused 1700-B ClientHellos saves 3400 B and approximately four TCP data s
- **Replace existing server padding with a ServerHello-tail copy** (C04-6): When a later server datagram already has sufficient padding, replace that padding with a protected Initial carrying identical ServerHello-tail CRYPTO bytes and a fresh packet number. Preserve every certificate/Finished byte and the datagram size. Adds zero wire bytes only when the required padding a
- **Research a negotiated two-packet TFO opening flight** (C04-33): A new, explicitly negotiated transport extension would send SYN plus an identified continuation before SYN-ACK and reassemble the unchanged TLS stream. Ordinary TFO does not supply this behavior. It removes no cryptographic bytes and adds extension metadata.
- **Overlap bounded encapsulation with remaining ClientHello arrival** (C04-38): Where the complete permitted hybrid share can arrive early, reorder prerequisites and use a bounded incremental parser to start ordinary library encapsulation provisionally. Commit no negotiation or response until the complete hello passes normal checks. Prefer existing record encoding. Reordering a
- **Begin certificate verification before CertificateVerify finishes arriving** (C04-39): End an authenticated record at Certificate/CompressedCertificate and separately permit client chain verification once that message is available. Keep ready records in one gather-write; preserve all final chain, signature and Finished checks. Adds 22 TLS bytes, targeting zero additional TCP packets.
- **Duplicate only IKE’s tiny final fragment** (C06-9): On selected impaired paths that must retain fragmentation, send one unchanged cached copy of SKF fragment #2 after a short gap. RFC 7383 permits only duplicate fragment #1 to retrigger an already-issued response. Adds one modeled 138-B IPv6 or 98-B IPv4 datagram per enabled request; at 20% enablemen
- **Remove residual TCP pacing spread after an initial-window increase** (C06-16): First establish whether Linux departure timestamps delay segments after the first ten. The threshold exists in v6.12 and v7.0. With IW20, two-segment batches, slow-start pacing at twice cwnd/RTT and no feedback, the last batch can depart about0.25 RTT after the initial burst. Test bounded faster com
- **Give a split TCP ClientHello enough first-turn FQ-CoDel credit** (C06-18): Instrument the new-to-old-flow transition. If the first packet exactly exhausts quantumQ, Q+1 can permit the short tail to dequeue before demotion. Use that as a diagnostic before testing bounded, repayable startup credit. Preserve host fairness and limit repeated eligibility. SYN history, empty que
- **Give short initial flights bounded completion credit in MAC flow queueing** (C06-26): Test a one-time repayable allowance for a small two-packet flight, capped by bytes and predicted airtime. Preserve station-level fairness, AQL and bounded aggregate startup privileges. Avoid TLS parsing and permanent quantum increases. No bytes or packets are saved; service order changes.
- **Prepare an early public share while ClientHello finishes arriving** (C02-12): In controlled clients, place the complete hybrid share early enough for provisional server import/preparation while later extensions arrive. With MSS 1,448, the 1,216-byte share data must start at offset 232 or earlier. Preserve PSK-last ordering, ECH privacy and all final validation before using re
- **Reserve initial pacing credit for both ClientHello datagrams** (C02-23): Give an affected connection a one-time two-MTU allowance within existing congestion and application rate limits, then resume normal pacing. The checked Quinn development pacer can cap its initial allowance at one MTU; released quinn-proto-0.11.19 retains a larger minimum. Changes no bytes or packet 
- **Move the 5G small-data threshold beyond two QUIC Initials** (C02-32): Where SDT is supported, test byte2000→byte4000 while independently ensuring adequate grants and server-flight/downlink handling. Eligibility counts queued data across all configured SDT bearers and additional conditions. Raising the threshold alone supplies no capacity. Zero TLS/IP byte reduction; s
- **Route offered PQ shares to compatible backends** (C01-10): At an existing authorized TLS-aware dispatcher, parse the complete ClientHello and choose a healthy backend accepting an offered share within the approved PQ tier. This addresses actual capability differences after preference-only HRRs are removed. A corrected hybrid retry saves roughly 1.8 KB, excl
- **Distribute exact certificate dictionaries by latency benefit** (C01-35): Negotiate signed/versioned public dictionaries, reconstruct the original DER certificates and perform ordinary validation. Rank updates by connection-weighted delay avoided per distributed byte. This retains the dictionary component of A08_scour#1 separately from its trust-anchor mechanism. Preloadi
- **Partition certificate SANs while charging for lost coalescing** (C01-38): Group hostnames using observed connection-reuse opportunities and ownership/deployment constraints. Optimize compressed complete-flight cost while charging for every added connection. Keep frequently co-accessed origins together. A 1-KB post-compression saving is the model target; raw SAN removal al

## Files

- `ideas-522.json.gz`: every idea with arithmetic, prior art, test plan and sources.
- `clusters-315.json.gz`: merged mechanisms.
- `verified-65.json.gz`: the adversarial checks.

## Limitations

- Self-reported novelty is unreliable; most 'possibly new' ideas were not checked against prior art.
- Half of the selected clusters got one or no skeptic check because of the usage limits.
- Numbers are model estimates with cited sources, not measurements. Nothing here is a result until tested.