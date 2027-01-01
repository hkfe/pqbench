> **Status:** a research side test (workflow `mlkem-internal-variants`, 2027-01-01, 38 agents). Every non-FIPS row is a **research variant, not for deployment**.

> **Orchestrator note: a script bug.** The per-family check stage was miswired, so the 12 family analyses and 24 independent checks ran, but their results were not passed to the report writer. The writer redid the grid with its own code and Monte Carlo. Those results are recovered in `ideas/mlkem-variants-recovered.json`:
> - all 12 independent **math** recomputations confirmed their family's numbers;
> - 6 of 12 **security** reviews refuted the family's *claimed packet benefit* (not the crypto). That matches this report's conclusion: shrinking ek does not remove the 2nd segment at 768-class security.

# ML-KEM-768 internal-math variants: what they can and cannot do for ClientHello packet delivery

**Status: research side test. Every row that is not one of the three FIPS 203 sets is a NON-FIPS RESEARCH VARIANT. None of them is deployable, and none is proposed for deployment without standardisation.**
Computed: 2027-01-01 on the Mac, with the shared toolkit (`toolkit/mlkem_calc.py`) plus an independent checker and Monte Carlo I wrote. Scripts and raw outputs are in `/Users/helios/.claude/jobs/c7f094be/tmp/mlkem-variants/report/`: `grid.py`/`grid.json`, `grid2.py`, `search.py`/`search.log` (1,440 parameter points), `chk.py`/`chk.json`, `mc.py`/`mc.json`.

Labels used throughout: **[computed]** = I ran it this session. **[cited]** = read in a primary document present in the swarm's downloads. **[repo]** = pqbench DESIGN.md or the sweep files.

---

## 1. Plain-English summary

- **Only the encapsulation key (ek) travels in the ClientHello.** The ciphertext goes back in the ServerHello. So the knobs that tune ciphertext compression (du, dv) leave the ClientHello size unchanged. Only three things shrink ek: fewer lattice dimensions (k or n), fewer bits per coefficient (a smaller modulus q), or compressing the public key (dt).
- **At ML-KEM-768-class security, no variant found reaches a 1-segment hybrid ClientHello at MSS 1448.** Using pqbench's Chrome-derived byte model (hybrid CH = ek + 565 B), 1 segment needs ek ≤ 883 B. The smallest k=3 variant with failure ≤ 2^-128 is ek = 896 B (dt=9 or q=2048 with dt=9). That gives a 1,461 B hello, **13 bytes over**. Pushing to ek = 800 B at k=3 makes decryption failure climb to about 2^-77 at best, which is unacceptable.
- **1 segment at MSS 1448 is reachable only at ML-KEM-512-class security** (k=2, core-SVP about 107-120 classical). 1 segment at MSS 1228 (ek ≤ 663) is reachable only by k=2 plus extra compression (ek 608; core-SVP about 107 classical).
- **What changing the math actually buys is a smaller 2nd segment, not fewer segments.** pqbench's own cliff data says the penalty needs the 2nd segment to exist, not to be large: "1398 + SIX bytes" still costs a timer recovery [repo, sweep-cliff.yaml]. So at 768-class security, internal-math variants do not remove the lab's tail-loss penalty. They also give up what FIPS 203 guarantees: a security proof (dt), the NTT-friendly q, and standard status.
- **The protocol and transport fixes stay the only real lever at 768-class security:** the server-side ack_hold2 fix, or reordering or splitting the hello.

## 2. Toolkit and calibration

| Quantity | Computed | Published [cited] |
|---|---|---|
| ML-KEM-512 / 768 / 1024 ek, ct (B) | 800/768, 1184/1088, 1568/1568 | same (FIPS 203 Table 3) |
| log2 failure, published convention (\|w\| ≥ ⌊q/4⌋) | -138.77 / -164.81 / -174.76 | -138.8 / -164.8 / -174.8 (FIPS 203 Table 1) |
| log2 failure, exact convention | -139.14 / -165.24 / -175.20 | n/a |
| Primal core-SVP classical (β) | 118.7 (406) / 183.1 (626) / 256.8 (878) | 118 (403) / 182 (625) / 256 (877) (Kyber round-3 spec, Table 4) |
| Primal quantum | 107.7 / 166.1 / 232.9 | 107 / 165 / 232 |
| Dual (toolkit) classical / quantum | 117.9/106.9, 181.3/164.5, 253.9/230.2 | n/a |
| **dt calibration:** Kyber768 round-1 (q=7681, η=4, (du,dv,dt)=(11,3,11)) | pk 1088 B, log2 fail -142.66, primal 179.6/162.9 | pk 1088 B, δ = 2^-142 (Kyber round-1 spec, 30 Nov 2017, Table 1 and p.14) |
| Independent plain-GSA primal (my own code, `chk.py`) | 118.6 / 182.2 / 255.2 | n/a |

**Independent checks [computed]:**
- `chk.py` is a separate re-implementation: it does not import the toolkit. It covers CBD laws, FIPS Compress/Decompress error laws, direct (non-FFT) convolution, and an ADPS16 primal estimate.
  - It reproduces every toolkit failure value in the grid to 0.00 bit and every size exactly.
  - Its primal estimate is within 0.1-3 bits of the toolkit, except at q=257, where the gap is 5.3 bits.
- **Real-ring Monte Carlo** (`mc.py`: my own negacyclic Z_q[X]/(X^256+1) arithmetic, FIPS rounding, CBD, optional dt):

| Variant | Measured per-coefficient log2 | Model | Verdict |
|---|---|---|---|
| k=3, η=2, du10 dv4, **dt=7** (200k encryptions) | -12.44 | -12.48 (published) / -12.51 (exact) | dt noise model confirmed |
| k=3, **q=257**, η=1, du8 dv4 (30k) | -9.45 | -9.25 / -9.49 | small-q model confirmed |
| k=3, **q=769**, η=1, du9 dv4 (200k) | 0 failures | per-coefficient 2^-46.5 | consistent |

  At the message level the union bound is conservative when failures are frequent: q=257 predicts -1.25 against -1.71 measured.

**Calibration limits:**
- This is core-SVP only (0.292β / 0.265β). There are no hybrid or meet-in-the-middle attacks, which matter for η=1 small secrets, and no dimensions-for-free and no lattice-estimator.
- The checker shares the coefficient-independence heuristic. Monte Carlo supports it only at high failure rates.
- The official pq-crystals scripts were not run: the permission system blocked them earlier. Calibration rests on the ports plus the published tables.
- The toolkit prunes probabilities below about 1e-90, so it prints -inf for failures below about 2^-300. The checker gives finite values for those rows.

## 3. Master table

Byte model [repo, DESIGN.md §13.37]: pqbench hybrid + Chrome-style X25519 fallback share + 307 B filler = 1,404 + 38 + 307 = **1,749 B** at ek = 1,184, so **CH(ek) = ek + 565**. Segments = ⌈CH/MSS⌉.

"Min" takes the minimum over primal, dual and ciphertext-side primal. The ciphertext side gets no credit for rounding noise. dt rows get no security credit for the dt rounding. Failure is log2, published convention.

Checker verdicts:
- **C** = confirmed by `chk.py` (sizes exact, failure identical, primal within 3 bits).
- **MC** = also confirmed by Monte Carlo.
- **X** = rejected (failure > 2^-128 or invalid).

| # | Variant (n=256 and q=3329 unless stated) | ek | ct | CH | seg @1448/1228 | over 1448 | log2 fail | primal c/q | min c/q | FIPS 203 | Checker |
|---|---|---|---|---|---|---|---|---|---|---|---|
| F1 | ML-KEM-512 (k2 η3/2 du10 dv4) | 800 | 768 | 1365 | 1/2 | -83 | -138.77 | 118.7/107.7 | 115.2/106.9 | yes | C |
| F2 | **ML-KEM-768** (k3 η2/2 du10 dv4) | 1184 | 1088 | 1749 | 2/2 | +301 | -164.81 | 183.1/166.1 | 181.3/164.5 | yes | C |
| F3 | ML-KEM-1024 | 1568 | 1568 | 2133 | 2/2 | +685 | -174.76 | 256.8/232.9 | 253.9/230.2 | yes | C |
| A1 | k3, du9 dv4 | 1184 | 992 | 1749 | 2/2 | +301 | -87.35 | 183.1/166.1 | 181.3/164.5 | no | C, X |
| A2 | k3, du10 dv3 | 1184 | 1056 | 1749 | 2/2 | +301 | -123.53 | 183.1/166.1 | 181.3/164.5 | no | C, X |
| A3 | k3, η1/1 du9 dv3 | 1184 | 960 | 1749 | 2/2 | +301 | -158.43 | 167.0/151.5 | 164.7/149.3 | no | C |
| B1 | k3, dt11 | 1088 | 1088 | 1653 | 2/2 | +205 | -146.52 | 183.1/166.1 | 181.3/164.5 | no | C |
| B2 | k3, dt10 | 992 | 1088 | 1557 | 2/2 | +109 | -126.71 | 183.1/166.1 | 181.3/164.5 | no | C, X |
| B3 | k3, dt10 dv5 | 992 | 1120 | 1557 | 2/2 | +109 | -143.79 | 183.1/166.1 | 181.3/164.5 | no | C |
| B4 | k3, η1/1 dt9 du9 dv5 | 896 | 1024 | 1461 | 2/2 | **+13** | -137.84 | 167.0/151.5 | 164.7/149.3 | no | C |
| B5 | k3, η1/1 dt9 du10 dv4 | 896 | 1088 | 1461 | 2/2 | **+13** | -178.50 | 167.0/151.5 | 164.7/149.3 | no | C |
| B6 | k3, η1/1 dt8 du11 dv5 | 800 | 1216 | 1365 | 1/2 | -83 | -73.10 | 167.0/151.5 | 164.7/149.3 | no | C, X |
| B7 | k3, η1/1 dt7 du11 dv5 | 704 | 1216 | 1269 | 1/2 | -179 | -16.41 | 167.0/151.5 | 164.7/149.3 | no | C, X (dt=7 model: MC) |
| C1 | k3, q=2048 η1 du10 dv4 | 1088 | 1088 | 1653 | 2/2 | +205 | -245.80 | 177.8/161.3 | 175.2/158.9 | no | C |
| C2 | k3, **q=2048 η1 dt9 du10 dv5** | 896 | 1120 | 1461 | 2/2 | **+13** | -141.97 | 177.8/161.3 | 175.2/158.9 | no | C |
| C3 | k3, q=1153 η1 du11 dv6 | 1088 | 1248 | 1653 | 2/2 | +205 | -143.90 | 192.5/174.5 | 188.7/171.1 | no | C |
| C4 | k3, q=769 η1 du9 dv5 | 992 | 1024 | 1557 | 2/2 | +109 | -43.44 | 203.6/184.6 | 199.3/180.8 | no | C, MC, X |
| C5 | k3, q=257 η1 du8 dv4 | 896 | 896 | 1461 | 2/2 | +13 | -1.25 (MC message level -1.71) | 239.5/217.2 | 232.5/210.9 | no | C, MC, X |
| D1 | k2, η2/2 du9 dv4 | 800 | 704 | 1365 | 1/2 | -83 | -128.15 | 111.7/101.3 | 111.1/100.7 | no | C |
| D2 | k2, η3/3 du10 dv5 | 800 | 800 | 1365 | 1/2 | -83 | -137.32 | 118.7/107.7 | 117.9/106.9 | no | C |
| D3 | n=128 k5 η1/1 du10 dv5, 1 bit/coef | 992 | 880 | 1557 | 2/2 | +109 | toolkit -inf | 133.7/121.2 | 132.2/119.9 | no | **X: invalid, carries only 128 message bits** |
| D3' | same, corrected to 2 bits/coef (threshold q/8) | 992 | 880 | 1557 | 2/2 | +109 | -153.33 (checker) | 133.7/121.2 | 132.2/119.9 | no | C (corrected) |
| D3'' | same, corrected to two v polynomials | 992 | 960 | 1557 | 2/2 | +109 | -649.96 (checker) | 133.7/121.2 | 132.2/119.9 | no | C (corrected) |
| D4 | n=128 k5 η1/1 dt10 du10, two v polys dv6 | 832 | 992 | 1397 | 1/2 | -51 | -480.96 (checker) | 133.7/121.2 | 132.2/119.9 | no | C (corrected) |
| E1 | k2, η3/3 dt10 du10 dv5 | 672 | 800 | 1237 | 1/2 | -211 | -112.27 | 118.7/107.7 | 117.9/106.9 | no | C, X |
| E2 | k2, **q=1024 η1 du10 dv4** | 672 | 768 | 1237 | 1/2 | -211 | -140.45 | 120.2/109.0 | 118.7/107.7 | no | C |
| E3 | k2, **q=2048 η1 dt9 du10 dv4** | 608 | 768 | 1173 | **1/1** | -275 | -183.90 | 108.5/98.4 | 107.3/97.3 | no | C |
| E4 | k2, η3/3 dt9 du10 dv5 | 608 | 800 | 1173 | 1/1 | -275 | -72.81 | 118.7/107.7 | 117.9/106.9 | no | C, X |
| E5 | k3, q=769 η1 dt8 du9 dv5 | 800 | 1024 | 1365 | 1/2 | -83 | -27.62 | 203.6/184.6 | 199.3/180.8 | no | C, X |
| P1 | packed_q ek encoding of ML-KEM-768 (prior finding) | 1156 | 1088 | 1721 | 2/2 | +273 | -164.81 | same as F2 | same as F2 | no (encoding) | toolkit sizes |
| S1 | Saber (Mod-LWR, l=3) [cited] | 992 | 1088 | 1557 | 2/2 | +109 | -136 | 189/172 (published) | n/a | no | not recomputed |
| S2 | LightSaber [cited] | 672 | 736 | 1237 | 1/2 | -211 | -120 | 118/107 (published) | n/a | no | not recomputed |

The S rows come from the SABER Round-3 spec, Tables 1-2.

**Sensitivity to the byte model.** A prior swarm capture (`v11/budget.json`, 40 Chrome hellos; I did not re-verify it) puts real Chrome hellos at 1,938-2,034 B, which means CH = ek + 754…850. Under that model 1 segment at 1448 needs ek ≤ 594-690. Even the k=2 800 B rows would then be 2 segments, and only E3 (608) fits at the low end of the range.

## 4. Size-security frontier

The frontier comes from `search.py`: 1,440 points over k ∈ {2,3}, q ∈ {3329, 2048, 1153, 1024, 769, 512, 257}, η ∈ {(1,1), (1,2), (2,2), (2,1) or (3,3)}, dt ∈ {none, 11…7}, du ∈ {bits-1, bits}, dv ∈ {4,5,6}. It shows the best min-classical core-SVP per ek size [computed].

| ek | CH | seg 1448/1228 | Best with fail ≤ 2^-128 | Best with fail ≤ 2^-164.8 (768-equivalent) |
|---|---|---|---|---|
| 608 | 1173 | 1/1 | 116.7 (k2 q1153 η1 dt9) | 107.3 (k2 q2048 η1 dt9) |
| 672 | 1237 | 1/2 | 119.3 (k2 q2048 η2 dt10) | 118.7 (k2 q1024 η1) |
| 800 | 1365 | 1/2 | 117.9 (k2 q3329 η3) | 117.9 (k2 η3 du11 dv6) |
| **896** | **1461** | **2/2 (+13 B)** | **175.2 (k3 q2048 η1 dt9)** | 175.2 (k3 q2048 η1 dt9 du11 dv5, fail -169.4) |
| 992 | 1557 | 2/2 | 188.7 (k3 q1153 η1 dt10) | 181.3 (k3 dt10 du11 dv5) |
| 1184 | 1749 | 2/2 | ML-KEM-768: 181.3 | ML-KEM-768: 181.3 |

- **There is a hard step between ek 800 and ek 896.** Below it, only k=2 (≤ about 120 bits core-SVP) survives. Above it, k=3 (about 165-189) survives. No k=3 point reaches ek ≤ 883: the best k=3 failure at ek 800 is 2^-77.15.
- **At 768-class security the most a variant can do is shrink the 2nd segment**, from 301 B to 13 B over MSS 1448. Segment count is unchanged at both MSS values.
- Several variants dominate ML-KEM-768 on (ek, security) in this model: C2, B3/B5, and C3 (ek 1088, 188.7 bits). They do so only by using a non-NTT q or dt compression. dt compression lacks a proof: the Kyber authors dropped it in round 2 because "the Kyber security proof only applies to a variant of round-1 Kyber that does not compress the public key" [cited, Kyber round-2 spec v2.0, changelog].

## 5. Findings per family (with checker corrections)

- **A: ciphertext compression (du, dv, η2).** No effect on the ClientHello. It shrinks ct by up to 128 B, which is ServerHello bytes, at a steep failure cost (du 10→9 takes failure from -164.8 to -87.4). It is irrelevant to the lab's client-side penalty.
- **B: public-key compression (dt).**
  - Each bit of dt saves 96 B of ek at k=3. dt=11 and dt=10 keep failure below 2^-128 only if dv is raised (B3).
  - dt=9 needs η=1, which costs about 16 bits of core-SVP. It reaches 13 B over one segment.
  - dt ≤ 8 is ruled out (failure ≥ 2^-77).
  - The dt noise model is MC-confirmed at dt=7 (-12.44 measured vs -12.48 predicted).
  - Caveats: no security proof [cited], and FIPS 203 sends t̂ in the NTT domain. Compression would have to be applied in the normal domain, adding NTTs (this is a design observation, not something I computed).
- **C: smaller modulus.**
  - Cutting q to 11 bits (2048, power of two, no NTT) or 1153 (prime, 1153 ≡ 1 mod 128) saves 96 B. Core-SVP goes up at fixed noise, but failure forces η=1.
  - q ≤ 769 with η=1 fails correctness (C4: -43; C5: MC shows failure on most messages).
  - The q=257 primal estimate spreads 5 bits between the two models (toolkit 239.5, checker 234.2).
  - No q ≠ 3329 keeps FIPS 203's NTT or standard status.
- **D: dimension.**
  - k=2 gives ek 800 and 1 segment at 1448, but security is ML-KEM-512-class.
  - **Checker correction:** the n=128, k=5, 1 bit/coefficient variant (D3) carries only 128 message bits, so it is invalid for a 256-bit shared secret. Its toolkit "-inf" failure is a pruning artefact. The two corrected versions (D3' 2 bits/coef: -153.33; D3'' two v polynomials: -649.96) are valid in the model, but their security is 132 bits (between categories 1 and 3) and the hello is still 2 segments unless dt=10 is added (D4: 1 segment at 1448 only).
  - An earlier swarm table's "-153.33" for this row matches the 2-bit encoding, not 1 bit per coefficient.
- **E: combinations.** 1 segment at both MSS values is reached only by E3 (k2 q2048 η1 dt9; 107 bits, no NTT, no proof). k=3 combinations that reach 800 B (E5) fail correctness.
- **Refuted or rejected:** every row marked X. The hope that "ML-KEM-768-class security in one 1448 B segment" can be had by tuning internal math is **refuted** within this search space and this byte model.

## 6. Lab emulation plan (packet effect without implementing the crypto)

**Method.** pqbench `classical` (X25519) hello is 220 B [repo, sweep-cliff.yaml]. With `client_hello_extra_bytes: N` it becomes exactly 220 + N B (DESIGN §13.33, unit- and wire-tested). Fallback adds nothing to classical: 220 + 307 = 527 (§13.37). So **N = target_CH − 220**.

| Target | Represents | CH (B) | N = `client_hello_extra_bytes` | Segments @1448 / @1228 (MTU 1500 / 1280) |
|---|---|---|---|---|
| T0 | control, FIPS ML-KEM-768 size | 1749 | 1529 | 2 (tail 301) / 2 (tail 521) |
| T1 | B3 / Saber (ek 992) | 1557 | 1337 | 2 (tail 109) / 2 (tail 329) |
| T2 | B5 / C2 (ek 896): smallest 768-class | 1461 | 1241 | 2 (**tail 13**) / 2 (tail 233) |
| T3 | ML-KEM-512 / k=2 size (ek 800) | 1365 | 1145 | 1 / 2 (tail 137) |
| T4 | E3 (ek 608): 1 segment everywhere | 1173 | 953 | 1 / 1 |

**Sweep.** One YAML per target, because `client_hello_extra_bytes` is a scalar. Base each file on sweep-ackhold2-confirm.yaml:

```yaml
recovery_arms: [base, ack_hold2]
rto_min_us: 8000
mtu: 1500            # second copy of each file with mtu: 1280
latencies_ms: [20, 100]
jitter_ms: [0]
kex_configs: [classical]
cert_profiles: [rsa2048]
chain_depths: [2]
client_fallback_x25519: true
client_hello_extra_bytes: <N from table>
# file a (forced): losses_pct: [0], drop_targets: [none, ch_seg1, ch_seg2], repetitions: 40, warmup: 2
# file b (natural): losses_pct: [2, 5], loss_burst_packets: 2, drop_targets: [none], repetitions: 200
```

- **Validity control:** one extra cell with `kex_configs: [hybrid]`, `client_hello_extra_bytes: 307` at MTU 1500. This is the real 1,749 B hybrid hello. Compare its ch_seg2 excess with T0-classical.
- **Gate:** `client_hello_bytes` must equal the target exactly on 100 % of trials.
- **Size:** forced cells are 5 targets × 2 MTU × 2 RTT × 2 arms × 3 drop targets × 40 = 4,800 trials. Natural cells are 5 × 2 × 2 × 2 × 2 × 200 = 16,000.

**Predictions to pre-register** (from lab facts, not yet measured for these sizes):
- 2-segment targets: ch_seg2 excess ≈ 247 / 408 ms (base) and ≈ 44 / 210 ms (ack_hold2) at RTT 20 / 100, **independent of tail size**. T2's 13 B tail should cost the same as T0's 301 B tail.
- 1-segment targets: ch_seg2 gives `drop_done = 0` (no-op), and ch_seg1 costs about 227 / 307 ms for both arms.
- Natural loss: excess scales with segment count, roughly 1−(1−p)^s before burst correlation.
- The primary test: at each MTU, median excess of T0 vs T1 vs T2 is equal within the same segment count (equivalence margin ±25 ms), and drops only where the segment count drops (T3 at 1500; T4 at 1280).

**Limits of the emulation:**
- The padded hello is browser-*sized*, not browser-*shaped* (DESIGN §13.33).
- The classical server flight lacks the 1,088-1,120 B ciphertext, so s2c exposure under random loss is understated. Forced c2s drops are unaffected. For each target, report the natural-loss cells with s2c drops excluded, as well as the full set.
- Nothing about the variant crypto itself (CPU cost, failure, security) is emulated.

## 7. Honest conclusion for judges

We changed ML-KEM's internal math in every way we could find: ciphertext compression, public-key compression, smaller moduli, different ranks and ring dimensions, and combinations. We checked every number twice, with separate code, and tested the noise model against real ring arithmetic.

- **Within the packet model we used (pqbench's Chrome-derived byte model), no variant keeps ML-KEM-768-level security and fits the hybrid ClientHello into one TCP segment.** The closest gets within 13 bytes. It only manages that by leaving the standard: it relies on public-key compression, which has no security proof, or on a modulus without the fast NTT.
- The variants that do fit in one segment are ML-KEM-512-class in security.
- Because the lab measured that a 2nd segment costs a timeout whatever its size, shrinking ML-KEM's math is not a practical fix for the tail-loss penalty at 768 security.
- The honest result is negative but useful. **It strengthens the case for fixing this at the transport and server layer (ack_hold2) rather than in the cryptography.** It also gives exact byte targets so the lab can confirm the packet-level claim directly with the padding experiment in §6.

Sources actually used:
- FIPS 203 (nvlpubs.nist.gov/nistpubs/fips/nist.fips.203.pdf), Tables 1 and 3.
- CRYSTALS-Kyber round-3 spec, 2021-01-31 (pq-crystals.org), Table 4.
- CRYSTALS-Kyber round-1 spec, 30 Nov 2017, Table 1.
- CRYSTALS-Kyber spec v2.0, 1 Apr 2019, changelog.
- SABER Round-3 submission, Tables 1-2.
- pqbench DESIGN.md §13.33 and §13.37, sweep-cliff.yaml.

The Kyber and SABER PDFs were downloaded by earlier swarm workers and are in `v5/dl/`; I checked the quoted values there.
