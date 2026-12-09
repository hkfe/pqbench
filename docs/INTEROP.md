# Interop and safety matrix for client- and server-side interventions

**Status:** evidence snapshot of 2026-12-09 (one run, Lima VM, loopback). It is **not a dataset**:
nothing here enters a results database. Tooling: `scripts/interop/`; decision: DESIGN.md §13.43;
raw rows: `docs/interop/run-2026-12-09/`.

The sweeps only ever pair pqbench-core with itself, so they cannot say whether an intervention
breaks *other* TLS stacks. This matrix asks that question for the interventions on the table:
the `tail_guard` arms (one or two dummy ChangeCipherSpec records right after the ClientHello,
each its own TCP segment; PR #3) and, as far as TLS can see it, the `ack_hold` server arm.

## Bottom line

1. **Every real TLS 1.3 server tested ignores an early CCS exactly as RFC 8446 §5 requires**:
   OpenSSL 3.5.5 `s_server` (3 configurations), nginx 1.28.3 (http and stream), Go 1.26.8
   `crypto/tls`, GnuTLS 3.8.12 and rustls 0.23.45. One or two CCS records right after the hello,
   coalesced with it, 100 ms late, after the server's flight, both before and after the flight,
   after a hello split at the 1448-byte MSS boundary (with the CCS alone or riding on the tail),
   and before a HelloRetryRequest all gave the same server reaction as the control, in 5 of 5
   repetitions per cell. Without a CCS, the hello split at all 6 offsets was also handled like
   the control. A junk record afterwards drew the same
   19-byte encrypted alert as the control, so the record layer was still alive and waiting for
   the client Finished.
2. **Complete 1-RTT handshakes with the actual `tail_guard` client agree** (`e2e`, PR #3 build
   at 24402c2): `guard_ccs` and `guard_ccs_x2` completed wherever `base` completed (10/10 each),
   and failed the same way wherever `base` failed. `base` itself did not complete everywhere:
   `openssl-x25519` and `gnutls` gave 0/10 on both hybrid hellos (`kex_mismatch`: they picked
   X25519, which pqbench-core refuses to measure), nginx http gave 0/10 on the filler hello (its
   ALPN check), and the TLS 1.2-only servers refused every TLS 1.3-only hello.
   The server's own verdict agrees where it is observable: Go and GnuTLS logged success and
   rustls reported success. OpenSSL and nginx log nothing on success, so their evidence is
   weaker. After the handshake they sent the same bytes on every arm. For `openssl s_server` those
   bytes are 182 B = two NewSessionTickets (158 B) plus a close_notify (24 B): with
   `-num_tickets 0` the count drops to 24 B on both `base` and `tail_guard`. OpenSSL sends
   tickets only after it has processed the client Finished. For nginx, a separate check with
   `openssl s_client -msg` against the same two configurations (`ssl_session_tickets off`, and
   also with `ssl_session_cache off`) counted **two NewSessionTicket messages** on every
   connection, for both groups: OpenSSL still issues TLS 1.3 tickets when nginx turns stateless
   tickets off. To `s_client` each ticket was a 57-byte message (an 83 B record); `s_server`'s
   two tickets to pqbench-core took 158 B (79 B records), and nginx sent pqbench-core the same
   158 B (http) and 158 + 25 + 24 = 207 B (stream: the tickets, the `ok\n` response record and a
   close_notify). That arithmetic fits two tickets from the same OpenSSL library, but the bytes
   nginx sent pqbench-core were not decoded, so it is strong but still indirect evidence.
   **No e2e handshake went through a HelloRetryRequest** (see "What the e2e run does not cover").
3. **rustls aborts the handshake on a third CCS** (`IllegalMiddleboxChangeCipherSpec`: rustls
   0.23.45 allows `allowed_middlebox_ccs = 2` per handshake, `common_state.rs`). So
   `guard_ccs_x2` is safe against rustls **only because** PR #3 suppresses rustls's own
   compatibility CCS. The `ccs_x2_and_after_flight` row shows what happens without that. None of
   the other stacks objected to three.
4. **An early CCS is fatal on TLS 1.2.** When the client also offers TLS 1.2 and the server picks
   it, OpenSSL, Go and GnuTLS all answer any CCS that arrives before ClientKeyExchange with a fatal
   `unexpected_message` (rows for the `openssl_default` hello). pqbench-core's client offers TLS 1.3
   only, so it is not exposed: a TLS 1.2-only server refuses its hello on every arm, guard or not.
   **A client that offers TLS 1.2 must not send the guard**, because it cannot know the version
   before the ServerHello arrives. This is the one real deployability restriction found here.
   Browsers offer TLS 1.2. RFC 8446 D.4 places a CCS straight after the ClientHello only when early
   data is offered, which implies a TLS 1.3 PSK and so a server already known to speak TLS 1.3.
5. **Bug-class models** (labelled MODELS, not real servers): a server that assumes the whole
   ClientHello arrives in one `read()` (`oneread`) already fails on any split hello, including the
   realistic 1448-byte MSS split of every post-quantum hello, so the guard cannot make it worse.
   The guard does not trip it on its own. A server that assumes the first read is exactly one
   record (`onerecord`) is broken by an early CCS whenever the CCS lands in the same read: always
   when coalesced, 2 to 5 of 5 per cell with no gap (a scheduling race on loopback), and 0/5 with
   a 100 ms gap or with the CCS after the flight. No real stack tested behaves like either model.
6. **`ack_hold`: no TLS-visible change, so no TLS interop risk and also no evidence here.**
   ack_hold withholds one pure TCP ACK in the server's kernel and leaves every TLS byte unchanged.
   The risk sits in *client TCP stacks* (how a client's TLP/RTO reacts when the partial ACK is
   withheld) and in middleboxes. A loopback matrix on a single Linux kernel cannot exercise either.
   The only related evidence is that every real server handled a hello whose tail arrived ≥100 ms
   after its head (`split_*`), and that is about server reassembly, not about ack_hold.

## Setup

All servers ran on 127.0.0.1 in the `pqbench` Lima VM (Ubuntu 26.04 LTS, kernel 7.0.0-38-generic,
aarch64) and shared one ECDSA P-256 certificate (`pqbench-core gen-certs --profiles ecdsa_p256
--depths 1`). Versions (`docs/interop/run-2026-12-09/versions.txt`, written by `setup.sh`):

| server (matrix name) | software | configuration |
|---|---|---|
| `openssl-tls13` | OpenSSL 3.5.5 (27 Jan 2026) `s_server` | `-tls1_3 -groups X25519MLKEM768:X25519 -www -no_ticket` |
| `openssl-default` | same | library defaults (TLS 1.2 + 1.3), `-www -no_ticket` |
| `openssl-x25519` | same | `-tls1_3 -groups X25519`: HelloRetryRequest for a P-256-only key share |
| `openssl-tls12` | same | `-tls1_2`: **TLS 1.2 only** |
| `nginx` | nginx 1.28.3 (Ubuntu), OpenSSL 3.5.5 | `http` server, TLS defaults, tickets off. Enforces ALPN |
| `nginx-stream` | nginx 1.28.3 + libnginx-mod-stream 1.28.3-2ubuntu1.14 | `stream` TLS terminator, no ALPN selection |
| `go` | Go 1.26.8 `crypto/tls` (`scripts/interop/goserver`) | defaults (TLS 1.2 + 1.3, X25519MLKEM768 on), tickets off |
| `go-tls12` | same | `MaxVersion = TLS 1.2` |
| `gnutls` | gnutls-serv 3.8.12 (libgnutls 3.8.12-2ubuntu1.1) | default priority, `--noticket`. **This build has no ML-KEM groups** (`gnutls-cli --list`) |
| `gnutls-tls12` | same | `--priority NORMAL:-VERS-TLS1.3` |
| `rustls` | pqbench-core server, rustls 0.23.45 / aws-lc-rs 1.18.1 | one process per probe, offers exactly the hello's lead group |
| `oneread` | **MODEL**, `scripts/interop/oneread_server.py` | rejects (decode_error) unless the whole ClientHello is in the first `recv()` |
| `onerecord` | **MODEL**, same file | rejects unless the first `recv()` is exactly one complete ClientHello record |

The models answer a fake ServerHello and never complete a handshake. Their rows show which *bug
class* an intervention would trip. They do not show that any deployed server has the bug.

### ClientHellos replayed (captured from the real clients by `matrix.py capture`)

| name | bytes | versions | key shares | source |
|---|---|---|---|---|
| `rustls_hybrid_chrome` | 1,749 | 1.3 | X25519MLKEM768, x25519 | pqbench-core client `--kex hybrid --fallback-x25519 --client-hello-extra 307` (the sweeps' browser-size hello, 2 segments at MTU 1500) |
| `rustls_classical` | 220 | 1.3 | x25519 | pqbench-core client `--kex classical` |
| `openssl_default` | 1,555 | 1.3, **1.2** | X25519MLKEM768, x25519 | `openssl s_client` defaults: the only hello that can reach a TLS 1.2 handshake |
| `openssl_hrr` | 283 | 1.3 | secp256r1 | `openssl s_client -tls1_3 -groups P-256:X25519`: forces an HRR from `openssl-tls13`, `openssl-x25519`, `rustls` |

### Cases (`probe.py cases`)

Each case is a list of writes. Every write is exactly one `send()` call with `TCP_NODELAY` and
`MSG_EOR`. A short send is recorded as an error and never completed with a second call.
`CCS` = `14 03 03 00 01 01`. `JUNK` = a 38-byte application_data record of 0xAA.

| case | writes (hybrid hello) | what it stands for |
|---|---|---|
| `plain` | 1749 | control |
| `ccs_coalesced` | 1755 | hello + CCS in one segment |
| `ccs` | 1749 · 6 | **guard_ccs**: CCS as its own segment, no delay |
| `ccs_x2` | 1749 · 6 · 6 | **guard_ccs_x2** |
| `ccs_x3` | 1749 · 6 · 6 · 6 | margin beyond any arm |
| `ccs_delayed` | 1749 · (100 ms) · 6 | CCS reaches a server that is already replying |
| `ccs_after_flight` | 1749 · (flight) · 6 | where `base` (rustls compat mode) sends its CCS |
| `ccs_early_and_after_flight` | 1749 · 6 · (flight) · 6 | guard_ccs if rustls's compat CCS were *not* suppressed |
| `ccs_x2_and_after_flight` | 1749 · 6 · 6 · (flight) · 6 | guard_ccs_x2 without suppression: 3 CCS per handshake |
| `junk_after_flight` | 1749 · (flight) · 38 | liveness control: the reaction to a bogus encrypted record |
| `ccs_then_junk_after_flight` | 1749 · 6 · (flight) · 38 | is the record layer alive after an early CCS? |
| `ccs_after_flight_then_junk` | 1749 · (flight) · 6 · (300 ms) · 38 | ... after a late CCS? |
| `split_1/5/9/mid/last` | e.g. 5 · (100 ms) · 1744 | hello split inside the record header, after it, after the handshake header, at half, before the last byte |
| `split_1448` | 1448 · (100 ms) · 301 | the real MSS split of a PQ hello at MTU 1500 |
| `split_1448_tail_ccs_coalesced` | 1448 · (100 ms) · 307 | the guard riding on a retransmitted tail |
| `split_1448_tail_then_ccs` | 1448 · (100 ms) · 301 · 6 | the guard after a late tail |

`(flight)` = wait for the ServerHello, then for 300 ms of silence (3 s cap). After the last write
the probe watches for 1 s. Custom plans run with `probe.py run --plan 'H[0:1448],sleep:0.1,H[1448:]+CCS'`.

## Precision: what was controlled and verified

* **Segmentation was verified on the wire, not assumed.** `matrix.py run --pcap` captured
  loopback with tcpdump and matched each probe's connection by (client port, server port, SYN). In
  this run **4,810 / 4,810 probes put exactly one TCP segment on the wire per planned write**.
  (An earlier version keyed on the client port alone; reused ephemeral ports made it report
  false mismatches. That is fixed and covered by a test.)
* **What the server's `read()` sees is timing, not segmentation.** Two back-to-back segments on
  loopback usually arrive before the server reads, so the "immediate" cases test a server that
  reads hello and CCS together. The 100 ms gaps test the other order. Both orders appear above.
* **Each cell is compared with a control on the same (server, hello)**: `plain` for the pre-flight
  cases, `junk_after_flight` for the two liveness cases. A cell is `=` only if all 5 repetitions
  gave the control's exact outcome string (progress, plaintext alert, records after the mark, and
  open/FIN/RST). `‡` marks a cell whose control *already failed* (a TLS 1.3-only hello at a TLS
  1.2-only server, the ALPN filler at nginx http). It is not a verdict. Its only variation is FIN
  versus RST (whether the CCS was still unread when the server closed, a kernel race) and
  whether the later writes were still sent.
* **A case whose later writes were never sent is marked "cut short"** (`(cut)` below). The server
  had already ended the connection, so the stimulus did not run in full. A cut-short outcome never
  counts as equal to the control. Without this rule, an early CCS that kills a TLS 1.2 handshake
  would match the junk control, which dies with the same alert for a different reason.
* **The probe never completes a handshake.** It holds no key-share secrets, so "progressed" means
  "sent a ServerHello/HRR and then behaved like the control". The `e2e` table closes that gap
  **for 1-RTT handshakes only** (next section). No application data is exchanged in either.
* **Every server record is counted in the compared outcome.** The outcome string ends in
  `recs hs:N ccs:N alert:N enc:N`, the count of every record the server sent, by content type.
  Without it, a pre-flight case (which has no mark) could hide a server that answered the
  stimulus with an extra encrypted record (an encrypted alert) and kept the socket open past the
  1 s window. Lengths are not compared (encrypted lengths wobble with the ECDSA signature).
  The snapshot rows predate the field; `report` derives it from their stored records, and
  re-rendering the snapshot with it changed no cell's verdict.
* **Encrypted alerts are reported by length only.** `enc[19]` is the size of a TLS 1.3 alert
  record; its contents cannot be read without the keys.
* **What the matrix does not cover:** middleboxes, other kernels/OSes, BoringSSL/Chrome, NSS,
  SChannel, s2n, Cloudflare/AWS front ends, application data, and loss. Each cell
  has n = 5 (probe) or n = 10 (e2e), so a failure rarer than about 1 in 5 or 1 in 10 could be missed.

## Results 1: probe matrix (`matrix.py run --reps 5 --pcap`)

`=` same as control (5/5) · `ctl` control row · `‡` control already failed, no verdict ·
`✗ x` differs, unanimous (`x` = alert received, or `FIN` = closed with no visible alert;
`(cut)` = the server ended the connection before the case's later writes) · `✗ k/5` differs in k
of 5 repetitions (timing-dependent) · MODEL columns are `oneread`/`onerecord`.

#### Hello `rustls_hybrid_chrome`

| case | openssl-tls13 | openssl-default | openssl-x25519 | nginx | nginx-stream | go | gnutls | rustls | openssl-tls12 | go-tls12 | gnutls-tls12 | oneread | onerecord |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `plain` | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl |
| `ccs_coalesced` | = | = | = | ‡ | = | = | = | = | ‡ | ‡ | ‡ | = | ✗ decode_error |
| `ccs` | = | = | = | ‡ | = | = | = | = | ‡ | ‡ | ‡ | = | ✗ decode_error |
| `ccs_x2` | = | = | = | ‡ | = | = | = | = | ‡ | ‡ | ‡ | = | ✗ decode_error |
| `ccs_x3` | = | = | = | ‡ | = | = | = | ✗ FIN | ‡ | ‡ | ‡ | = | ✗ 4/5 |
| `ccs_delayed` | = | = | = | ‡ | = | = | = | = | ‡ | ‡ | ‡ | = | = |
| `ccs_after_flight` | = | = | = | ‡ | = | = | = | = | ‡ | ‡ | ‡ | = | = |
| `ccs_early_and_after_flight` | = | = | = | ‡ | = | = | = | = | ‡ | ‡ | ‡ | = | ✗ decode_error (cut) |
| `ccs_x2_and_after_flight` | = | = | = | ‡ | = | = | = | ✗ FIN | ‡ | ‡ | ‡ | = | ✗ decode_error (cut) |
| `junk_after_flight` | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl |
| `ccs_then_junk_after_flight` | = | = | = | ‡ | = | = | = | = | ‡ | ‡ | ‡ | = | ✗ decode_error (cut) |
| `ccs_after_flight_then_junk` | = | = | = | ‡ | = | = | = | = | ‡ | ‡ | ‡ | = | = |
| `split_1` | = | = | = | ‡ | = | = | = | = | ‡ | ‡ | ‡ | ✗ decode_error (cut) | ✗ decode_error (cut) |
| `split_5` | = | = | = | ‡ | = | = | = | = | ‡ | ‡ | ‡ | ✗ decode_error (cut) | ✗ decode_error (cut) |
| `split_9` | = | = | = | ‡ | = | = | = | = | ‡ | ‡ | ‡ | ✗ decode_error (cut) | ✗ decode_error (cut) |
| `split_mid` | = | = | = | ‡ | = | = | = | = | ‡ | ‡ | ‡ | ✗ decode_error (cut) | ✗ decode_error (cut) |
| `split_last` | = | = | = | ‡ | = | = | = | = | ‡ | ‡ | ‡ | ✗ decode_error (cut) | ✗ decode_error (cut) |
| `split_1448` | = | = | = | ‡ | = | = | = | = | ‡ | ‡ | ‡ | ✗ decode_error (cut) | ✗ decode_error (cut) |
| `split_1448_tail_ccs_coalesced` | = | = | = | ‡ | = | = | = | = | ‡ | ‡ | ‡ | ✗ decode_error (cut) | ✗ decode_error (cut) |
| `split_1448_tail_then_ccs` | = | = | = | ‡ | = | = | = | = | ‡ | ‡ | ‡ | ✗ decode_error (cut) | ✗ decode_error (cut) |

#### Hello `openssl_default`

| case | openssl-tls13 | openssl-default | openssl-x25519 | nginx | nginx-stream | go | gnutls | rustls | openssl-tls12 | go-tls12 | gnutls-tls12 | oneread | onerecord |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `plain` | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl |
| `ccs_coalesced` | = | = | = | = | = | = | = | = | ✗ unexpected_message | ✗ unexpected_message | ✗ unexpected_message | = | ✗ decode_error |
| `ccs` | = | = | = | = | = | = | = | = | ✗ unexpected_message | ✗ unexpected_message | ✗ unexpected_message | = | ✗ 4/5 |
| `ccs_x2` | = | = | = | = | = | = | = | = | ✗ unexpected_message | ✗ unexpected_message | ✗ unexpected_message | = | ✗ decode_error |
| `ccs_x3` | = | = | = | = | = | = | = | ✗ FIN | ✗ 5/5 | ✗ 5/5 | ✗ unexpected_message | = | ✗ 4/5 |
| `ccs_delayed` | = | = | = | = | = | = | = | = | ✗ unexpected_message | ✗ unexpected_message | ✗ unexpected_message | = | = |
| `ccs_after_flight` | = | = | = | = | = | = | = | = | ✗ unexpected_message | ✗ unexpected_message | ✗ unexpected_message | = | = |
| `ccs_early_and_after_flight` | = | = | = | = | = | = | = | = | ✗ unexpected_message (cut) | ✗ unexpected_message (cut) | ✗ unexpected_message (cut) | = | ✗ decode_error (cut) |
| `ccs_x2_and_after_flight` | = | = | = | = | = | = | = | ✗ FIN | ✗ unexpected_message (cut) | ✗ unexpected_message (cut) | ✗ unexpected_message (cut) | = | ✗ decode_error (cut) |
| `junk_after_flight` | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl |
| `ccs_then_junk_after_flight` | = | = | = | = | = | = | = | = | ✗ unexpected_message (cut) | ✗ unexpected_message (cut) | ✗ unexpected_message (cut) | = | ✗ 2/5 |
| `ccs_after_flight_then_junk` | = | = | = | = | = | = | = | = | ✗ unexpected_message (cut) | ✗ unexpected_message (cut) | ✗ unexpected_message (cut) | = | = |
| `split_1` | = | = | = | = | = | = | = | = | = | = | = | ✗ decode_error (cut) | ✗ decode_error (cut) |
| `split_5` | = | = | = | = | = | = | = | = | = | = | = | ✗ decode_error (cut) | ✗ decode_error (cut) |
| `split_9` | = | = | = | = | = | = | = | = | = | = | = | ✗ decode_error (cut) | ✗ decode_error (cut) |
| `split_mid` | = | = | = | = | = | = | = | = | = | = | = | ✗ decode_error (cut) | ✗ decode_error (cut) |
| `split_last` | = | = | = | = | = | = | = | = | = | = | = | ✗ decode_error (cut) | ✗ decode_error (cut) |
| `split_1448` | = | = | = | = | = | = | = | = | = | = | = | ✗ decode_error (cut) | ✗ decode_error (cut) |
| `split_1448_tail_ccs_coalesced` | = | = | = | = | = | = | = | = | ✗ unexpected_message | ✗ unexpected_message | ✗ unexpected_message | ✗ decode_error (cut) | ✗ decode_error (cut) |
| `split_1448_tail_then_ccs` | = | = | = | = | = | = | = | = | ✗ unexpected_message | ✗ unexpected_message | ✗ unexpected_message | ✗ decode_error (cut) | ✗ decode_error (cut) |

#### Hello `rustls_classical`

| case | openssl-tls13 | openssl-default | openssl-x25519 | nginx | nginx-stream | go | gnutls | rustls | openssl-tls12 | go-tls12 | gnutls-tls12 | oneread | onerecord |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `plain` | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl |
| `ccs_coalesced` | = | = | = | = | = | = | = | = | ‡ | ‡ | ‡ | = | ✗ decode_error |
| `ccs` | = | = | = | = | = | = | = | = | ‡ | ‡ | ‡ | = | ✗ decode_error |
| `ccs_x2` | = | = | = | = | = | = | = | = | ‡ | ‡ | ‡ | = | ✗ 4/5 |
| `ccs_x3` | = | = | = | = | = | = | = | ✗ FIN | ‡ | ‡ | ‡ | = | ✗ 5/5 |
| `ccs_delayed` | = | = | = | = | = | = | = | = | ‡ | ‡ | ‡ | = | = |
| `ccs_after_flight` | = | = | = | = | = | = | = | = | ‡ | ‡ | ‡ | = | = |
| `ccs_early_and_after_flight` | = | = | = | = | = | = | = | = | ‡ | ‡ | ‡ | = | ✗ 4/5 |
| `ccs_x2_and_after_flight` | = | = | = | = | = | = | = | ✗ FIN | ‡ | ‡ | ‡ | = | ✗ decode_error (cut) |
| `junk_after_flight` | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl |
| `ccs_then_junk_after_flight` | = | = | = | = | = | = | = | = | ‡ | ‡ | ‡ | = | ✗ decode_error (cut) |
| `ccs_after_flight_then_junk` | = | = | = | = | = | = | = | = | ‡ | ‡ | ‡ | = | = |
| `split_1` | = | = | = | = | = | = | = | = | ‡ | ‡ | ‡ | ✗ decode_error (cut) | ✗ decode_error (cut) |
| `split_5` | = | = | = | = | = | = | = | = | ‡ | ‡ | ‡ | ✗ decode_error (cut) | ✗ decode_error (cut) |
| `split_9` | = | = | = | = | = | = | = | = | ‡ | ‡ | ‡ | ✗ decode_error (cut) | ✗ decode_error (cut) |
| `split_mid` | = | = | = | = | = | = | = | = | ‡ | ‡ | ‡ | ✗ decode_error (cut) | ✗ decode_error (cut) |
| `split_last` | = | = | = | = | = | = | = | = | ‡ | ‡ | ‡ | ✗ decode_error (cut) | ✗ decode_error (cut) |

#### Hello `openssl_hrr`

| case | openssl-tls13 | openssl-default | openssl-x25519 | nginx | nginx-stream | go | gnutls | rustls | openssl-tls12 | go-tls12 | gnutls-tls12 | oneread | onerecord |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `plain` | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl |
| `ccs_coalesced` | = | = | = | = | = | = | = | = | ‡ | ‡ | ‡ | = | ✗ decode_error |
| `ccs` | = | = | = | = | = | = | = | = | ‡ | ‡ | ‡ | = | ✗ 4/5 |
| `ccs_x2` | = | = | = | = | = | = | = | = | ‡ | ‡ | ‡ | = | ✗ 2/5 |
| `ccs_x3` | = | = | = | = | = | = | = | ✗ FIN | ‡ | ‡ | ‡ | = | ✗ 4/5 |
| `ccs_delayed` | = | = | = | = | = | = | = | = | ‡ | ‡ | ‡ | = | = |
| `ccs_after_flight` | = | = | = | = | = | = | = | = | ‡ | ‡ | ‡ | = | = |
| `ccs_early_and_after_flight` | = | = | = | = | = | = | = | = | ‡ | ‡ | ‡ | = | ✗ 4/5 |
| `ccs_x2_and_after_flight` | = | = | = | = | = | = | = | ✗ FIN | ‡ | ‡ | ‡ | = | ✗ decode_error (cut) |
| `junk_after_flight` | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl | ctl |
| `ccs_then_junk_after_flight` | = | = | = | = | = | = | = | = | ‡ | ‡ | ‡ | = | ✗ 4/5 |
| `ccs_after_flight_then_junk` | = | = | = | = | = | = | = | = | ‡ | ‡ | ‡ | = | = |
| `split_1` | = | = | = | = | = | = | = | = | ‡ | ‡ | ‡ | ✗ decode_error (cut) | ✗ decode_error (cut) |
| `split_5` | = | = | = | = | = | = | = | = | ‡ | ‡ | ‡ | ✗ decode_error (cut) | ✗ decode_error (cut) |
| `split_9` | = | = | = | = | = | = | = | = | ‡ | ‡ | ‡ | ✗ decode_error (cut) | ✗ decode_error (cut) |
| `split_mid` | = | = | = | = | = | = | = | = | ‡ | ‡ | ‡ | ✗ decode_error (cut) | ✗ decode_error (cut) |
| `split_last` | = | = | = | = | = | = | = | = | ‡ | ‡ | ‡ | ✗ decode_error (cut) | ✗ decode_error (cut) |

Reading the tables:

* **`rustls` `✗ FIN` on `ccs_x3` / `ccs_x2_and_after_flight`.** The server log says
  `peer misbehaved: IllegalMiddleboxChangeCipherSpec` in 5/5 for all four hellos (with the HRR
  hello too). The FIN arrives with no visible alert record. A pqbench-core server ends the
  connection on that error.
* **TLS 1.2 `✗ unexpected_message` (`openssl_default` hello only).** The server sends its whole
  TLS 1.2 flight (ServerHello … ServerHelloDone) and then rejects the CCS because it expects a
  ClientKeyExchange. The `ccs_delayed`, `ccs_after_flight` and split + CCS rows show that *any*
  position before ClientKeyExchange is fatal. For a real TLS 1.2 client, `ccs_after_flight` is a
  protocol violation by construction, so that row says nothing about `base`. `(cut)`: the first
  CCS was already fatal, so the later records were never sent.
* **`‡` everywhere under `nginx` for `rustls_hybrid_chrome`.** nginx's http module answers the
  sweep's ALPN filler (DESIGN §13.33: 307 B of made-up protocol names) with a fatal
  `no_application_protocol`, so the hello never reaches a handshake there. `nginx-stream` (same
  binary and OpenSSL, no ALPN selection) shows that nginx's TLS stack behaves like the rest. This
  is a property of the **filler**, not of any intervention. Never send the filler hello at real
  servers and read the result as a handshake.
* **MODEL columns.** `oneread` fails on every split (5/5) and on nothing else. `onerecord` fails
  whenever an early CCS shares the first read: always when coalesced, and 2 to 5 of 5 per cell
  with no gap, depending on whether scheduling let the server read the hello alone. Since the
  probe now polls the socket between writes, the CCS leaves a few microseconds later than in the
  first run, and that shifted some cells from 5/5 to 4/5. It never fails with a 100 ms gap or
  with a CCS after the flight.
* **Negotiated groups** (`plain`, from the ServerHello): X25519MLKEM768 from OpenSSL, nginx, Go and
  rustls for the hybrid hellos. x25519 from GnuTLS (no ML-KEM in this build) and `openssl-x25519`.
  secp256r1 from every server that has P-256 for `openssl_hrr`, and an HRR (to x25519) from
  `openssl-tls13`, `openssl-x25519` and `rustls`.

Superseded runs from the same day. (1) Before the pcap fix and the TLS 1.2-only Go/GnuTLS servers:
two `gnutls` cells where 1 of 5 repetitions showed no ServerHello within the 1 s window (`ccs_x3`,
`ccs_delayed`). A 20-repetition rerun of those cells gave 20/20 progressed, and both later runs
gave 5/5. The likely cause is a scheduling delay in the single-threaded `gnutls-serv` while the
VM was busy, but this is not proven. (2) Before the review fixes (no cut-short marking, no
socket poll between writes): the same verdict for every real-stack cell, except that the masked
TLS 1.2 `ccs_*_junk` cells showed as `=`. (3) A first attempt at the final run stopped when the
one-shot rustls server failed to start once with no output. The rustls server is now restarted
up to twice, with its output logged, and the rerun below needed no restart.

## Results 2: complete 1-RTT handshakes with the tail_guard client (`matrix.py e2e --reps 10`)

Client: pqbench-core built from PR #3 (`engine/tail-guard-arm` at 24402c2; the PR tip 1124281
changes only comments in `pqbench-core/src`), `--recovery-arm base|tail_guard
--tail-guard-variant guard_ccs|guard_ccs_x2`, TLS 1.3 only. Hello configs:
`hybrid_chrome_filler` = `--kex hybrid --fallback-x25519 --client-hello-extra 307`,
`hybrid_chrome` = the same without filler (1,442 B), `classical` = `--kex classical`.
Cell = client handshakes completed / attempts.

| hello | arm | openssl-tls13 | openssl-default | openssl-x25519 | nginx | nginx-stream | go | gnutls | rustls | openssl-tls12 | go-tls12 | gnutls-tls12 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `hybrid_chrome_filler` | `base` | 10/10 | 10/10 | 0/10 kex_mismatch | 0/10 tls | 10/10 | 10/10 | 0/10 kex_mismatch | 10/10 | 0/10 tls | 0/10 tls | 0/10 tls |
| `hybrid_chrome_filler` | `guard_ccs` | 10/10 | 10/10 | 0/10 kex_mismatch | 0/10 tls | 10/10 | 10/10 | 0/10 kex_mismatch | 10/10 | 0/10 tls | 0/10 tls | 0/10 tls |
| `hybrid_chrome_filler` | `guard_ccs_x2` | 10/10 | 10/10 | 0/10 kex_mismatch | 0/10 io+tls | 10/10 | 10/10 | 0/10 kex_mismatch | 10/10 | 0/10 tls | 0/10 tls | 0/10 tls |
| `hybrid_chrome` | `base` | 10/10 | 10/10 | 0/10 kex_mismatch | 10/10 | 10/10 | 10/10 | 0/10 kex_mismatch | 10/10 | 0/10 tls | 0/10 tls | 0/10 tls |
| `hybrid_chrome` | `guard_ccs` | 10/10 | 10/10 | 0/10 kex_mismatch | 10/10 | 10/10 | 10/10 | 0/10 kex_mismatch | 10/10 | 0/10 tls | 0/10 tls | 0/10 tls |
| `hybrid_chrome` | `guard_ccs_x2` | 10/10 | 10/10 | 0/10 kex_mismatch | 10/10 | 10/10 | 10/10 | 0/10 kex_mismatch | 10/10 | 0/10 tls | 0/10 io+tls | 0/10 tls |
| `classical` | `base` | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 | 0/10 tls | 0/10 tls | 0/10 tls |
| `classical` | `guard_ccs` | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 | 0/10 tls | 0/10 tls | 0/10 tls |
| `classical` | `guard_ccs_x2` | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 | 0/10 tls | 0/10 tls | 0/10 io+tls |

* **The guard really ran.** On every completed guard handshake the client reported
  `records_sent` = 1 (`guard_ccs`) or 2 (`guard_ccs_x2`), `compat_ccs_suppressed` = 1 and
  `eor` = true (190/190 each). On loopback (MTU 65536) the hello itself is one segment.
* **The server agreed where that is observable**, which the client alone cannot prove. rustls
  reported success in its own JSON (90/90). The Go server logged `handshake ok` (90/90).
  gnutls-serv printed its post-handshake session description (30/30, and also on the 60
  `kex_mismatch` rows). The OpenSSL servers and nginx log nothing on success. Their evidence is
  the post-handshake bytes (`ph` in `e2e.md`), identical on every arm: 182 B from `s_server`,
  which the `-num_tickets 0` control identifies as two NewSessionTickets plus a close_notify, and
  158 B (http) / 207 B (stream) from nginx, which an `s_client -msg` check shows sending two
  NewSessionTickets despite `ssl_session_tickets off` (bottom line 2).
* **Every failure is arm-independent.** `kex_mismatch` = the server picked X25519 from the
  fallback key share (GnuTLS has no ML-KEM; `openssl-x25519` by design), and pqbench-core rejects a
  group it was not asked to measure. The TLS handshake itself completed: GnuTLS logged success and
  OpenSSL sent its tickets. `tls` = TLS 1.2-only servers refusing a TLS 1.3-only hello
  (`protocol_version` / `handshake_failure`), and nginx http refusing the ALPN filler. `io` (5 of
  the 300 TLS 1.2 + nginx failures, all on `guard_ccs_x2`) = the client's second guard write hit
  EPIPE because the server had already sent its alert and closed. It is the same refusal, seen one
  syscall earlier.

### What the e2e run does not cover: HelloRetryRequest

pqbench-core aborts the handshake on a HelloRetryRequest by design (the sweeps measure one group
per trial), and every e2e hello carries an x25519 key share, so `openssl-x25519` picked X25519
directly. **No complete handshake through an HRR was run with the guard.** The probe covers the
HRR path only up to the HRR: with the `openssl_hrr` hello, one or two CCS before the HRR gave the
control's reaction on every TLS 1.3 server, but the probe never sends a second ClientHello.
Beyond the HRR the evidence is only the servers' CCS limits:

* rustls allows **two CCS per handshake in total**, and the HRR does not reset the count. With
  `guard_ccs_x2`, the two guard records use up the limit before the HRR, so **any** CCS after the
  second ClientHello (re-sending the guard, or a compatibility CCS) is the fatal third one. The
  probe's `ccs_x2_and_after_flight` row on the HRR hello (two CCS, then one after the HRR) shows
  rustls aborting on exactly that, 5/5. `guard_ccs` (one before the HRR) leaves room for one more.
* So `guard_ccs_x2` is safe through an HRR only if the client sends **no** CCS after the second
  ClientHello. PR #3's client never reaches that point (it aborts on the HRR); a deployable client
  must be built and tested for it.

## What this means for each intervention

| intervention | verdict from this matrix |
|---|---|
| `tail_guard` / `guard_ccs` (TLS 1.3-only client, compat CCS suppressed) | **No interop failure found** against OpenSSL 3.5.5, nginx 1.28.3, Go 1.26.8, GnuTLS 3.8.12 or rustls 0.23.45, in the probe or in complete **1-RTT** handshakes. No complete handshake through an HRR was run (one CCS before the HRR leaves rustls room for one more). Deployability restriction: **do not send it from a client that offers TLS 1.2** (finding 4). |
| `tail_guard` / `guard_ccs_x2` | Same as above, **provided the client's own compatibility CCS stays suppressed**. Otherwise a rustls server sees 3 CCS and aborts (finding 3). **Through an HRR, safe against rustls only if the client sends no CCS at all after the second ClientHello** (untested end to end; see the HRR section). |
| a guard that keeps the compat CCS (`ccs_early_and_after_flight`) | 2 CCS per handshake: accepted by every TLS 1.3 stack tested. TLS 1.2 restriction as above. |
| `ack_hold` (server) | Changes no TLS bytes, so no TLS-level interop risk; **this matrix gives no evidence about its real risk** (client TCP stacks, middleboxes). |
| buggy servers of the `onerecord` class | An early CCS breaks them. No tested real stack behaves like this. A deployment would need field data (e.g. a canary) to bound how common such servers are. |

## Reproduce

In the VM, from a clone of this branch (never from `~/pqbench`). Do not run it while a sweep is
running (`ps -eo args | grep '[p]qbench sweep'`):

```bash
git clone https://github.com/hkfe/pqbench ~/wt/interop && cd ~/wt/interop   # this branch
scripts/interop/setup.sh                 # apt: gnutls-bin golang-go nginx libnginx-mod-stream tcpdump
                                         # (nginx.service is masked first); builds pqbench-core and
                                         # the Go server; certs + versions.txt in ~/interop-work
python3 scripts/interop/matrix.py capture                    # ~/interop-work/hellos/*.bin
python3 scripts/interop/matrix.py run --reps 5 --pcap --out ~/interop-work/full3   # ~10 min
python3 scripts/interop/matrix.py e2e --client PATH/TO/tail-guard/pqbench-core --reps 10 \
        --out ~/interop-work/e2e2                                                # ~3 min
python3 scripts/interop/matrix.py report --out ~/interop-work/full3          # re-render only
```

One server, one case, by hand:

```bash
python3 scripts/interop/probe.py hello ~/interop-work/hellos/rustls_hybrid_chrome.bin
python3 scripts/interop/probe.py run --port 44303 --hello ~/interop-work/hellos/rustls_hybrid_chrome.bin \
        --case ccs_x2 --reps 5
python3 scripts/interop/probe.py run --port 44303 --hello ~/interop-work/hellos/rustls_hybrid_chrome.bin \
        --plan 'H[0:1448],sleep:0.1,H[1448:]+CCS,flight,mark,CCS'
```

The snapshot in `docs/interop/run-2026-12-09/`: `matrix.md` (full outcome strings per cell,
re-rendered with the record counts; the verdicts are unchanged),
`results.jsonl.gz` (every probe: records with timestamps, alerts, writes, wire segments, server
log excerpt), `e2e.md` / `e2e.jsonl.gz`, `hellos.json`, `versions.txt`. The probe run used
branch commit 65be20f and the e2e run 6079702 (they differ only in the rustls-server restart).
`versions.txt` was written earlier, at 53d94e9, by `SKIP_APT=1 setup.sh`, so its `repo:` line is
**not** the commit of either run. Nothing was installed or upgraded in between. These e2e rows
predate per-row provenance: from this PR on, every e2e row carries the client binary (path,
sha256, version, git commit of its repository), the harness commit and each server's binary and
version, and each run writes `provenance.json`.
To re-derive the tables: `gunzip -k results.jsonl.gz && python3 scripts/interop/matrix.py report
--out docs/interop/run-2026-12-09`.
