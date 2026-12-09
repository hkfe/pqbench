//! The **tail guard** (the `tail_guard` recovery arm and its `tail_guard_<arm>` combinations, DESIGN.md §13.42).
//!
//! # The mechanism under test
//!
//! A browser-size hybrid ClientHello (1,749 B) leaves as TWO segments at MSS 1448: a full first
//! segment and a ~300 B tail. When the TAIL is lost, nothing follows it, so the server never sees a
//! later segment, never sends a duplicate ACK / SACK, and the client's only way out is a full
//! retransmission timeout (p50 ~264 ms at 20 ms RTT, re-armed at the first segment's ACK). When the
//! FIRST segment is lost, the tail arrives out of order, the server SACKs it, and RACK recovers in
//! ~1.25 RTT. The asymmetry is purely "is there a segment after the lost one".
//!
//! The tail guard manufactures that later segment for free: immediately after the ClientHello the
//! client writes a 6-byte TLS 1.3 dummy `change_cipher_spec` record (`14 03 03 00 01 01`) that leaves
//! as its OWN TCP segment. If the tail is lost, the guard arrives out of order, the server SACKs it,
//! and the tail-loss case should recover like the first-segment-loss case (RACK / TLP rather than
//! RTO). `guard_ccs_x2` sends two such segments, so a guard lost together with the tail still leaves
//! one behind.
//!
//! # Why a CCS, and why it is legal
//!
//! RFC 8446 §5: "An implementation may receive an unencrypted record of type change_cipher_spec
//! consisting of the single byte value 0x01 at any time after the first ClientHello message has been
//! sent or received and before the peer's Finished message has been received and MUST simply drop
//! it without further processing." Appendix D.4 (middlebox compatibility mode) even names this very
//! position for the client's dummy CCS when it offers early data: "immediately after the first
//! ClientHello". So the guard costs the server nothing but a record header parse, needs no server
//! change, and is invisible to the TLS transcript.
//!
//! # rustls's own compatibility CCS, and the count limit
//!
//! rustls 0.23.45 always emits ONE dummy CCS itself (`client/tls13.rs::emit_fake_ccs`, called when
//! the ServerHello is processed, i.e. right before the client's Finished flight), and a rustls
//! SERVER accepts at most TWO CCS records per handshake (`common_state.rs::TemperCounters`,
//! `allowed_middlebox_ccs: 2` — "one after each ClientHello"); a third is a fatal
//! `IllegalMiddleboxChangeCipherSpec`. There is no rustls option to turn the client's CCS off, so
//! this layer SUPPRESSES it on the wire instead: once the guard is out, the first outgoing record
//! that is exactly a CCS is dropped (the guard has already played its compatibility role, so the
//! server sees an RFC-conformant stream either way). Net effect:
//!
//! | arm / variant | CCS records on the wire | extra bytes vs `base` |
//! |---|---|---|
//! | `base` | 1 (rustls's, with the Finished flight) | 0 |
//! | `guard_ccs` | 1 (the guard; rustls's suppressed) | **0** — the CCS only moves |
//! | `guard_ccs_x2` | 2 (both guards; rustls's suppressed) | 6 |
//!
//! Without suppression `guard_ccs_x2` would put three CCS records on the wire and every rustls server
//! would abort the handshake (`a_third_ccs_is_fatal_to_a_rustls_server` below proves it). BoringSSL
//! allows 32; other stacks were not tested — see DESIGN §13.42 for the deployability caveat.
//!
//! # Making it its own segment
//!
//! `TCP_NODELAY` is already set on both sockets, but that alone does not stop Linux from appending
//! the guard to the ClientHello's partially filled tail skb if that skb is still unsent (e.g.
//! autocorked behind the first segment). So the ClientHello write and every guard write go out with
//! `MSG_EOR` ([`crate::counting::ByteCounters::set_eor`]): `tcp_sendmsg_locked` marks the last skb
//! `eor`, and `tcp_skb_can_collapse_to()` then refuses to append to it — which also exempts it from
//! autocorking and from retransmission collapsing. That is verified ON THE WIRE, not assumed: the
//! sweep's pcap analysis counts the CCS records that left before the server's first data frame and
//! how many of them rode alone in a frame (`pre_reply_ccs_records` / `pre_reply_ccs_frames`).
//!
//! # Layering
//!
//! ```text
//!     rustls ClientConnection  <->  GuardStream (this module: inserts guards, drops rustls's CCS)
//!                              <->  Box<dyn ReadWrite> from Transport::wrap
//!                              <->  CountingStream<TcpStream>  (wire byte counters, MSG_EOR)
//! ```
//!
//! The guard sits ABOVE the counting layer, so `bytes_client_to_server` includes it (it is on the
//! wire) and `write_calls` counts its writes. The client corrects `client_hello_bytes` (bytes
//! written before the first read) by the guard bytes, so that column keeps meaning "the
//! ClientHello". The server is unchanged and cannot tell the guard from rustls's CCS.

use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex};

use crate::counting::ByteCounters;
use crate::transport::ReadWrite;

/// The dummy TLS 1.3 `change_cipher_spec` record: type 20, legacy version 0x0303, length 1,
/// payload 0x01 (RFC 8446 §5 — the only CCS value a TLS 1.3 peer must accept and drop).
pub const CCS_RECORD: [u8; 6] = [0x14, 0x03, 0x03, 0x00, 0x01, 0x01];

/// TLS record content types the filter cares about.
const CT_CCS: u8 = 0x14;
const CT_HANDSHAKE: u8 = 0x16;

/// Whether `MSG_EOR` is expected to work here (the tail guard's segment separation rests on it).
/// Off Linux the guard is still written as its own `write()`, but without the end-of-record mark
/// nothing guarantees a separate segment; the result says `eor: false` and the arm is not failed,
/// because a non-Linux row is never a dataset row (DESIGN.md §13.32).
pub const TAIL_GUARD_EOR_SUPPORTED: bool = cfg!(target_os = "linux");

/// How many guard records, and of what shape. CLI spelling `guard_ccs` / `guard_ccs_x2`.
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    Hash,
    clap::ValueEnum,
    serde::Serialize,
    serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum GuardVariant {
    /// One 6-byte CCS segment after the ClientHello (net zero extra bytes: rustls's CCS is dropped).
    #[default]
    #[value(name = "guard_ccs")]
    GuardCcs,
    /// Two separate 6-byte CCS segments (+6 bytes): survives the loss of one guard with the tail.
    #[value(name = "guard_ccs_x2")]
    GuardCcsX2,
}

impl GuardVariant {
    /// The canonical name used in JSON, the CLI and the database.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::GuardCcs => "guard_ccs",
            Self::GuardCcsX2 => "guard_ccs_x2",
        }
    }

    /// Number of guard records (= intended separate TCP segments) this variant sends.
    pub fn records(self) -> u32 {
        match self {
            Self::GuardCcs => 1,
            Self::GuardCcsX2 => 2,
        }
    }
}

/// What the tail guard actually did on this connection — the audit trail of one client trial.
/// `None` in `TrialResult.tail_guard` on the server and on every arm that sends no guard.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GuardInfo {
    /// The variant the CLI asked for.
    pub variant: GuardVariant,
    /// Guard records actually written (each in its own `write()` / `send(2)`).
    pub records_sent: u32,
    /// Guard bytes actually written (6 per record).
    pub bytes_sent: u64,
    /// Bytes of the first flight (the ClientHello record) written before the first guard.
    pub client_hello_bytes: Option<u64>,
    /// Writes of the ClientHello + guards that asked for `MSG_EOR`, and those the kernel accepted
    /// it on. `eor` is true iff every one of them was accepted.
    pub eor_requested_writes: u64,
    pub eor_writes: u64,
    pub eor: bool,
    /// rustls's own compatibility-mode CCS records dropped from the stream (expected: 1 on a
    /// completed handshake; 0 if the handshake failed before the ServerHello was processed).
    pub compat_ccs_suppressed: u32,
    /// The first failure, if any (e.g. the guard write failed).
    pub error: Option<String>,
}

impl GuardInfo {
    /// True when the guard did not go out as configured: an error, a wrong record count, or (on
    /// Linux, where it is required) a guard / ClientHello write without an accepted `MSG_EOR`.
    /// A treatment row that silently ran without its treatment would poison the comparison, so
    /// the client turns this into a hard `config` failure (exit 2).
    pub fn failed(&self) -> bool {
        self.error.is_some()
            || self.records_sent != self.variant.records()
            || (TAIL_GUARD_EOR_SUPPORTED && !self.eor)
    }

    /// The message the client fails the trial with when [`Self::failed`].
    pub fn failure_message(&self) -> String {
        if let Some(e) = &self.error {
            return e.clone();
        }
        if self.records_sent != self.variant.records() {
            return format!(
                "{} guard record(s) sent, {} expected",
                self.records_sent,
                self.variant.records()
            );
        }
        format!(
            "MSG_EOR accepted on {} of {} ClientHello/guard writes",
            self.eor_writes, self.eor_requested_writes
        )
    }
}

/// Outgoing TLS record parser state (records may straddle `write()` calls).
#[derive(Debug, Default)]
struct RecordCursor {
    /// Header bytes collected so far for the record being parsed (< 5 while collecting).
    header: Vec<u8>,
    /// Body bytes of the current record still to come; `None` while collecting a header.
    body_left: Option<usize>,
    /// Content type of the current record.
    content_type: u8,
    /// Whether the current record is being dropped (rustls's compat CCS).
    dropping: bool,
}

/// Where the connection is relative to the guard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// The ClientHello has not been fully written yet: writes carry `MSG_EOR`.
    FirstFlight,
    /// The guards are out; one CCS from rustls may still be suppressed.
    GuardSent,
}

/// The `Read + Write` layer between rustls and the transport that inserts the guard records after
/// the ClientHello and drops rustls's own compatibility CCS (see the module docs).
pub struct GuardStream {
    inner: Box<dyn ReadWrite>,
    counters: Arc<ByteCounters>,
    info: Arc<Mutex<GuardInfo>>,
    variant: GuardVariant,
    phase: Phase,
    cursor: RecordCursor,
    /// rustls CCS records still to drop.
    suppress_left: u32,
    /// First-flight bytes held back until the ClientHello record is complete, so that the whole
    /// hello goes out as ONE end-of-record write (an end-of-record mark mid-hello would split it).
    pending: Vec<u8>,
    /// `ByteCounters::eor_counts()` when the guard took over, to attribute only our writes.
    eor_base: (u64, u64),
}

impl GuardStream {
    /// Wrap `inner`. `counters` must be the [`ByteCounters`] of the `CountingStream` underneath
    /// (that is where `MSG_EOR` is applied); `info` is shared with the handshaker, which reads it
    /// after the handshake because the stream itself is boxed away.
    pub fn new(
        inner: Box<dyn ReadWrite>,
        counters: Arc<ByteCounters>,
        variant: GuardVariant,
        info: Arc<Mutex<GuardInfo>>,
    ) -> Self {
        if let Ok(mut i) = info.lock() {
            *i = GuardInfo {
                variant,
                ..GuardInfo::default()
            };
        }
        let eor_base = counters.eor_counts();
        Self {
            inner,
            counters,
            info,
            variant,
            phase: Phase::FirstFlight,
            cursor: RecordCursor::default(),
            suppress_left: 1,
            pending: Vec::new(),
            eor_base,
        }
    }

    fn with_info(&self, f: impl FnOnce(&mut GuardInfo)) {
        if let Ok(mut i) = self.info.lock() {
            f(&mut i);
        }
    }

    /// Write `bytes` completely, with `MSG_EOR` while in the first flight.
    fn forward(&mut self, bytes: &[u8], eor: bool) -> io::Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        if eor {
            self.counters.set_eor(true);
        }
        let r = self.inner.write_all(bytes);
        if eor {
            self.counters.set_eor(false);
        }
        r
    }

    /// The ClientHello record just completed: flush it (end-of-record), then send the guards,
    /// each as its own end-of-record write.
    fn emit_guards(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        let mut ch = std::mem::take(&mut self.pending);
        ch.append(out);
        self.forward(&ch, true)?;
        let ch_bytes = ch.len() as u64;
        self.with_info(|i| i.client_hello_bytes = Some(ch_bytes));
        for _ in 0..self.variant.records() {
            if let Err(e) = self.forward(&CCS_RECORD, true) {
                let msg = format!("guard write failed: {e}");
                self.with_info(|i| {
                    if i.error.is_none() {
                        i.error = Some(msg);
                    }
                });
                return Err(e);
            }
            self.with_info(|i| {
                i.records_sent += 1;
                i.bytes_sent += CCS_RECORD.len() as u64;
            });
        }
        let (req, ok) = self.counters.eor_counts();
        let (req, ok) = (req - self.eor_base.0, ok - self.eor_base.1);
        self.with_info(|i| {
            i.eor_requested_writes = req;
            i.eor_writes = ok;
            i.eor = req > 0 && ok == req;
        });
        self.phase = Phase::GuardSent;
        Ok(())
    }

    /// Run `buf` through the record filter, forwarding what survives. Every byte of `buf` is
    /// consumed (either forwarded or deliberately dropped) or an error is returned.
    fn filter_write(&mut self, buf: &[u8]) -> io::Result<()> {
        let mut out: Vec<u8> = Vec::with_capacity(buf.len() + 2 * CCS_RECORD.len());
        let mut i = 0;
        while i < buf.len() {
            match self.cursor.body_left {
                None => {
                    let take = (5 - self.cursor.header.len()).min(buf.len() - i);
                    self.cursor.header.extend_from_slice(&buf[i..i + take]);
                    i += take;
                    if self.cursor.header.len() < 5 {
                        continue;
                    }
                    let h = std::mem::take(&mut self.cursor.header);
                    let len = usize::from(u16::from_be_bytes([h[3], h[4]]));
                    self.cursor.content_type = h[0];
                    self.cursor.dropping = self.phase == Phase::GuardSent
                        && self.suppress_left > 0
                        && h[0] == CT_CCS
                        && len == 1;
                    if !self.cursor.dropping {
                        out.extend_from_slice(&h);
                    }
                    self.cursor.body_left = Some(len);
                    if len == 0 {
                        self.record_done(&mut out)?;
                    }
                }
                Some(left) => {
                    let take = left.min(buf.len() - i);
                    if !self.cursor.dropping {
                        out.extend_from_slice(&buf[i..i + take]);
                    }
                    i += take;
                    self.cursor.body_left = Some(left - take);
                    if left == take {
                        self.record_done(&mut out)?;
                    }
                }
            }
        }
        if self.phase == Phase::FirstFlight {
            self.pending.append(&mut out);
            return Ok(());
        }
        self.forward(&out, false)
    }

    fn record_done(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        self.cursor.body_left = None;
        if self.cursor.dropping {
            self.cursor.dropping = false;
            self.suppress_left -= 1;
            self.with_info(|i| i.compat_ccs_suppressed += 1);
            return Ok(());
        }
        // rustls's first flight is exactly one handshake record (the ClientHello; < 16 KiB for
        // every configuration this harness can build), so its end is the guard's moment.
        if self.phase == Phase::FirstFlight && self.cursor.content_type == CT_HANDSHAKE {
            self.emit_guards(out)?;
        }
        Ok(())
    }
}

impl Read for GuardStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl Write for GuardStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.filter_write(buf)?;
        Ok(buf.len())
    }

    /// rustls writes a whole flight with one `write_vectored`; flatten it so record boundaries
    /// that straddle slices are parsed exactly like a single buffer.
    fn write_vectored(&mut self, bufs: &[io::IoSlice<'_>]) -> io::Result<usize> {
        let flat: Vec<u8> = bufs.iter().flat_map(|b| b.iter().copied()).collect();
        self.filter_write(&flat)?;
        Ok(flat.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::counting::{ArmTimeout, CountingStream};
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::time::Instant;

    /// Records every `send` the counting layer makes, and whether it asked for `MSG_EOR`.
    /// `(bytes of one send, whether it asked for MSG_EOR)`.
    type Send = (Vec<u8>, bool);
    #[derive(Clone, Default)]
    struct Wire(Rc<RefCell<Vec<Send>>>);
    struct WireStream(Wire);
    impl Read for WireStream {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }
    }
    impl Write for WireStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.0.borrow_mut().push((buf.to_vec(), false));
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl ArmTimeout for WireStream {
        fn send_eor(&self, buf: &[u8]) -> Option<io::Result<usize>> {
            self.0.0.borrow_mut().push((buf.to_vec(), true));
            Some(Ok(buf.len()))
        }
    }
    // The test double is single-threaded; the trait object needs no Send here.
    fn guard(variant: GuardVariant) -> (GuardStream, Wire, Arc<Mutex<GuardInfo>>) {
        let wire = Wire::default();
        let cs = CountingStream::new(WireStream(wire.clone()), Instant::now());
        let counters = cs.counters();
        let info = Arc::new(Mutex::new(GuardInfo::default()));
        let g = GuardStream::new(Box::new(cs), counters, variant, Arc::clone(&info));
        (g, wire, info)
    }

    fn record(ct: u8, body: &[u8]) -> Vec<u8> {
        let mut r = vec![ct, 0x03, 0x03];
        r.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
        r.extend_from_slice(body);
        r
    }

    #[test]
    fn ccs_record_is_the_rfc8446_dummy() {
        assert_eq!(CCS_RECORD, [20, 3, 3, 0, 1, 1]);
        assert_eq!(GuardVariant::default(), GuardVariant::GuardCcs);
        assert_eq!(GuardVariant::GuardCcs.as_str(), "guard_ccs");
        assert_eq!(GuardVariant::GuardCcsX2.as_str(), "guard_ccs_x2");
        assert_eq!(GuardVariant::GuardCcs.records(), 1);
        assert_eq!(GuardVariant::GuardCcsX2.records(), 2);
        for v in [GuardVariant::GuardCcs, GuardVariant::GuardCcsX2] {
            let json = serde_json::to_string(&v).unwrap();
            assert_eq!(json, format!("\"{}\"", v.as_str()));
        }
    }

    /// The core contract: ClientHello (end-of-record) | guard(s), each its own end-of-record send |
    /// then the rest of the stream with rustls's CCS removed and nothing else touched.
    #[test]
    fn guards_follow_the_client_hello_and_rustls_ccs_is_dropped() {
        for variant in [GuardVariant::GuardCcs, GuardVariant::GuardCcsX2] {
            let (mut g, wire, info) = guard(variant);
            let ch = record(CT_HANDSHAKE, &[0x01; 1744]); // 1749 B, the browser-size hybrid hello
            g.write_all(&ch).unwrap();
            // second flight: rustls's CCS + an encrypted Finished, in one vectored write
            let fin = record(0x17, &[0xAA; 53]);
            let n = g
                .write_vectored(&[io::IoSlice::new(&CCS_RECORD), io::IoSlice::new(&fin)])
                .unwrap();
            assert_eq!(
                n,
                CCS_RECORD.len() + fin.len(),
                "every byte is reported consumed"
            );
            // a later CCS-shaped record is NOT dropped: only one suppression is budgeted
            g.write_all(&CCS_RECORD).unwrap();

            let sends = wire.0.borrow().clone();
            let n = variant.records() as usize;
            assert_eq!(
                sends[0],
                (ch.clone(), true),
                "ClientHello first, end-of-record"
            );
            for k in 0..n {
                assert_eq!(sends[1 + k], (CCS_RECORD.to_vec(), true), "guard {k}");
            }
            assert_eq!(sends[1 + n], (fin.clone(), false), "Finished, CCS stripped");
            assert_eq!(sends[2 + n], (CCS_RECORD.to_vec(), false));
            assert_eq!(sends.len(), 3 + n);

            let i = info.lock().unwrap().clone();
            assert_eq!(i.variant, variant);
            assert_eq!(i.records_sent, variant.records());
            assert_eq!(i.bytes_sent, 6 * u64::from(variant.records()));
            assert_eq!(i.client_hello_bytes, Some(1749));
            assert_eq!(i.compat_ccs_suppressed, 1);
            assert_eq!(
                (i.eor_requested_writes, i.eor_writes),
                (1 + n as u64, 1 + n as u64)
            );
            assert!(i.eor);
            assert!(i.error.is_none());
            assert!(!i.failed(), "{}", i.failure_message());
        }
    }

    /// Record boundaries that straddle writes (header split, body split) are parsed correctly.
    #[test]
    fn records_split_across_writes_are_handled() {
        let (mut g, wire, info) = guard(GuardVariant::GuardCcs);
        let ch = record(CT_HANDSHAKE, &[0x02; 300]);
        g.write_all(&ch[..3]).unwrap();
        g.write_all(&ch[3..100]).unwrap();
        assert_eq!(info.lock().unwrap().records_sent, 0, "no guard mid-hello");
        assert!(
            wire.0.borrow().is_empty(),
            "nothing leaves before the hello is complete"
        );
        g.write_all(&ch[100..]).unwrap();
        // rustls's CCS arriving byte by byte is still recognised and dropped
        for b in CCS_RECORD {
            g.write_all(&[b]).unwrap();
        }
        let sends = wire.0.borrow().clone();
        // the hello is held back until complete, then goes out as ONE end-of-record write; the
        // guard follows; rustls's copy of the CCS is gone
        assert_eq!(sends, vec![(ch.clone(), true), (CCS_RECORD.to_vec(), true)]);
        let i = info.lock().unwrap().clone();
        assert_eq!(i.compat_ccs_suppressed, 1);
        assert_eq!(i.client_hello_bytes, Some(305));
    }

    /// A guard that could not be marked end-of-record must fail the arm on Linux.
    #[test]
    fn failure_predicate() {
        let ok = GuardInfo {
            variant: GuardVariant::GuardCcsX2,
            records_sent: 2,
            bytes_sent: 12,
            eor_requested_writes: 3,
            eor_writes: 3,
            eor: true,
            ..GuardInfo::default()
        };
        assert!(!ok.failed());
        let short = GuardInfo {
            records_sent: 1,
            ..ok.clone()
        };
        assert!(short.failed());
        assert!(
            short
                .failure_message()
                .contains("1 guard record(s) sent, 2 expected")
        );
        let errored = GuardInfo {
            error: Some("boom".into()),
            ..ok.clone()
        };
        assert!(errored.failed());
        let no_eor = GuardInfo {
            eor_writes: 0,
            eor: false,
            ..ok
        };
        assert_eq!(no_eor.failed(), TAIL_GUARD_EOR_SUPPORTED);
    }

    /// Why rustls's own CCS must be suppressed: a rustls SERVER accepts at most two dummy CCS
    /// records per handshake (`TemperCounters::allowed_middlebox_ccs`), and a third is fatal. So
    /// `guard_ccs_x2` (2 guards) plus rustls's compatibility CCS (1) would kill every handshake.
    /// Pins the rustls 0.23.45 behaviour this module's design rests on: if a rustls upgrade
    /// changes it, this test says so before a sweep does.
    #[test]
    fn a_third_ccs_is_fatal_to_a_rustls_server() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
        let ck = rcgen::generate_simple_self_signed(vec!["pqbench.local".to_string()]).unwrap();
        let cert = CertificateDer::from(ck.cert.der().to_vec());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
        let server_cfg = Arc::new(
            rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                .with_no_client_auth()
                .with_single_cert(vec![cert.clone()], key)
                .unwrap(),
        );
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );

        for (ccs_count, ok) in [(1, true), (2, true), (3, false)] {
            let name = ServerName::try_from("pqbench.local").unwrap();
            let mut client = rustls::ClientConnection::new(Arc::clone(&client_cfg), name).unwrap();
            let mut server = rustls::ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
            let mut ch = Vec::new();
            client.write_tls(&mut ch).unwrap();
            server.read_tls(&mut ch.as_slice()).unwrap();
            server.process_new_packets().unwrap();
            let mut result = Ok(());
            for _ in 0..ccs_count {
                server.read_tls(&mut CCS_RECORD.as_slice()).unwrap();
                if let Err(e) = server.process_new_packets() {
                    result = Err(e);
                    break;
                }
            }
            match (ok, result) {
                (true, Ok(())) => {}
                (
                    false,
                    Err(rustls::Error::PeerMisbehaved(
                        rustls::PeerMisbehaved::IllegalMiddleboxChangeCipherSpec,
                    )),
                ) => {}
                (ok, r) => panic!("{ccs_count} CCS: expected ok={ok}, got {r:?}"),
            }
        }
    }
}
