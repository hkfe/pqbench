//! `Handshaker`: one TLS 1.3 handshake, fully instrumented (DESIGN.md §3.6).

pub mod client;
pub mod server;

use std::io::{Read, Write};
use std::time::{Duration, Instant};

use crate::config::{KeyExchangeConfig, group_name};
use crate::counting::ByteCounters;
use crate::error::PqbenchError;
use crate::result::{NegotiatedGroup, TrialResult};

pub use client::ClientHandshaker;
pub use server::ServerHandshaker;

/// Performs ONE handshake and returns the result. Measurement failures that still produce a
/// `TrialResult` (kex mismatch, HRR, TLS alert, I/O error, timeout) are returned as
/// `Ok(result with success=false)`; `Err` is reserved for failures before a `TrialResult`
/// can be populated (configuration errors).
pub trait Handshaker {
    fn run(&self) -> Result<TrialResult, PqbenchError>;
}

/// Upper bound on the close_notify exchange after the handshake.
pub const CLOSE_BOUND: Duration = Duration::from_secs(2);

/// Size on the wire of an encrypted TLS 1.3 alert record with a 16-byte AEAD tag (true for all
/// three TLS 1.3 suites): 5 header + 2 alert + 1 inner content type + 16 tag.
pub const TLS13_ALERT_RECORD_BYTES: u64 = 24;

/// The client sends its close_notify immediately after its Finished, in a separate segment.
/// When both segments are already in the server's receive buffer, the single `read()` that
/// completes the server's handshake also consumes the alert, so `bytes_read` at handshake end
/// over-counts by exactly one alert record. `process()` is idempotent here (every buffered
/// record was already processed by `complete_io`), so `peer_has_closed()` tells whether the
/// alert was coalesced. Returns the bytes to move from the handshake count to the
/// post-handshake count (0 or [`TLS13_ALERT_RECORD_BYTES`]).
pub fn coalesced_close_notify_bytes(conn: &mut dyn HandshakeIo) -> u64 {
    match conn.process() {
        Ok(state) if state.peer_has_closed() => TLS13_ALERT_RECORD_BYTES,
        _ => 0,
    }
}

/// Shared post-handshake validation: `handshake_kind` must be `Some(Full)` (else
/// `HelloRetryRequest` / `Protocol`) and the negotiated codepoint must equal
/// `kex.expected_codepoint()` (else `KexMismatch`).
pub fn validate_negotiation(
    common: &rustls::CommonState,
    kex: KeyExchangeConfig,
) -> Result<NegotiatedGroup, PqbenchError> {
    match common.handshake_kind() {
        Some(rustls::HandshakeKind::Full) => {}
        Some(other) => {
            return Err(PqbenchError::HelloRetryRequest {
                kind: format!("{other:?}"),
            });
        }
        None => {
            return Err(PqbenchError::Protocol(
                "handshake kind unknown after handshake".into(),
            ));
        }
    }
    let group = common
        .negotiated_key_exchange_group()
        .ok_or_else(|| PqbenchError::Protocol("no key exchange group negotiated".into()))?;
    let name = group.name();
    let codepoint = u16::from(name);
    let negotiated = NegotiatedGroup {
        name: group_name(name),
        codepoint,
    };
    if codepoint != kex.expected_codepoint() {
        return Err(PqbenchError::KexMismatch {
            expected: kex.expected_group_name(),
            got: negotiated.name,
            codepoint,
        });
    }
    Ok(negotiated)
}

/// Copy `tls_version`, `cipher_suite`, `handshake_kind` and the negotiated group (when any)
/// from the connection into the result.
pub fn record_negotiation(result: &mut TrialResult, common: &rustls::CommonState) {
    result.tls_version = common.protocol_version().map(|v| format!("{v:?}"));
    result.cipher_suite = common
        .negotiated_cipher_suite()
        .map(|s| format!("{:?}", s.suite()));
    result.handshake_kind = common.handshake_kind().map(|k| format!("{k:?}"));
    result.kex_group_negotiated = common.negotiated_key_exchange_group().map(|g| {
        let n = g.name();
        NegotiatedGroup {
            name: group_name(n),
            codepoint: u16::from(n),
        }
    });
}

/// Names of the groups the provider offers (exactly one in this build).
pub fn offered_groups(provider: &rustls::crypto::CryptoProvider) -> Vec<String> {
    provider
        .kx_groups
        .iter()
        .map(|g| group_name(g.name()))
        .collect()
}

/// One-time crypto initialisation, run BEFORE anything that is timed.
///
/// aws-lc seeds its RNG lazily on the first `fill()` in a process (CPU jitter-entropy
/// self-test included); measured on this machine at ~16.5 ms, versus ~2 µs afterwards.
/// Every trial is a fresh process, so without this the server would pay that cost while
/// processing the ClientHello — inside `handshake_ns` — and every cell would carry a
/// ~16 ms harness artefact. The client already pays it before `connect()` (key share
/// generation in `ClientConnection::new`), but we make it explicit on both sides.
/// Returns the time spent so callers may record it. Never fails: a warm-up error simply
/// means the real operation will surface the same error later.
pub fn warm_up_crypto(provider: &rustls::crypto::CryptoProvider) -> Duration {
    let start = Instant::now();
    let mut buf = [0u8; 32];
    let _ = provider.secure_random.fill(&mut buf);
    for group in &provider.kx_groups {
        let _ = group.start();
    }
    start.elapsed()
}

/// Remaining budget from `start` with `timeout`, never zero (a zero socket timeout would mean
/// "block forever" to the kernel).
pub fn remaining_budget(start: Instant, timeout: Duration) -> Duration {
    let rem = timeout.saturating_sub(start.elapsed());
    if rem.is_zero() {
        Duration::from_millis(1)
    } else {
        rem
    }
}

/// Drive `complete_io` until the handshake is done, aborting when `deadline` passes.
///
/// rustls runs the whole handshake inside ONE `complete_io` call and swallows a socket timeout
/// once some bytes moved in that call, so the check between iterations is only a backstop: the
/// per-syscall enforcement lives in `CountingStream` (`ByteCounters::set_deadline`), which
/// fails a call issued after the deadline with `TimedOut` and re-arms the socket timeout to the
/// remaining budget before every read/write.
pub fn drive_handshake(
    conn: &mut dyn HandshakeIo,
    io: &mut dyn crate::transport::ReadWrite,
    deadline: Instant,
    budget: Duration,
) -> Result<(), PqbenchError> {
    while conn.handshaking() {
        if Instant::now() >= deadline {
            return Err(PqbenchError::Timeout(budget));
        }
        conn.complete(io)
            .map_err(|e| PqbenchError::from_io(e, budget))?;
    }
    Ok(())
}

/// Minimal object-agnostic view of a rustls connection used by [`drive_handshake`] and
/// [`drain_until_closed`]. Implemented for `ClientConnection` and `ServerConnection`.
pub trait HandshakeIo {
    fn handshaking(&self) -> bool;
    fn complete(
        &mut self,
        io: &mut dyn crate::transport::ReadWrite,
    ) -> std::io::Result<(usize, usize)>;
    fn read_from(&mut self, rd: &mut dyn Read) -> std::io::Result<usize>;
    fn write_to(&mut self, wr: &mut dyn Write) -> std::io::Result<usize>;
    fn process(&mut self) -> Result<rustls::IoState, rustls::Error>;
    fn wants_to_write(&self) -> bool;
}

macro_rules! impl_handshake_io {
    ($t:ty) => {
        impl HandshakeIo for $t {
            fn handshaking(&self) -> bool {
                self.is_handshaking()
            }
            fn complete(
                &mut self,
                mut io: &mut dyn crate::transport::ReadWrite,
            ) -> std::io::Result<(usize, usize)> {
                self.complete_io(&mut io)
            }
            fn read_from(&mut self, rd: &mut dyn Read) -> std::io::Result<usize> {
                self.read_tls(rd)
            }
            fn write_to(&mut self, wr: &mut dyn Write) -> std::io::Result<usize> {
                self.write_tls(wr)
            }
            fn process(&mut self) -> Result<rustls::IoState, rustls::Error> {
                self.process_new_packets()
            }
            fn wants_to_write(&self) -> bool {
                self.wants_write()
            }
        }
    };
}
impl_handshake_io!(rustls::ClientConnection);
impl_handshake_io!(rustls::ServerConnection);

/// Write everything rustls has queued (e.g. a close_notify) and flush.
pub fn flush_pending(
    conn: &mut dyn HandshakeIo,
    io: &mut dyn crate::transport::ReadWrite,
) -> std::io::Result<()> {
    while conn.wants_to_write() {
        if conn.write_to(io)? == 0 {
            break;
        }
    }
    io.flush()
}

/// Read TLS records until the peer's close_notify arrives (`peer_has_closed`) or EOF, or
/// `deadline` passes. Timeouts and errors are swallowed: a slow close is not a failure.
pub fn drain_until_closed(
    conn: &mut dyn HandshakeIo,
    io: &mut dyn crate::transport::ReadWrite,
    deadline: Instant,
) {
    // The peer's close_notify may already have been consumed together with its last
    // handshake record; never block waiting for something that has arrived.
    if matches!(conn.process(), Ok(state) if state.peer_has_closed()) {
        return;
    }
    loop {
        if Instant::now() >= deadline {
            return;
        }
        match conn.read_from(io) {
            Ok(0) => return,
            Ok(_) => match conn.process() {
                Ok(state) if state.peer_has_closed() => return,
                Ok(_) => {}
                Err(_) => return,
            },
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}

/// Upper bound on the graceful close after a FAILED handshake.
pub const ABORT_CLOSE_BOUND: Duration = Duration::from_millis(500);

/// Best-effort graceful close after a failed handshake: flush any queued alert, briefly drain
/// the peer (so no unread data is left in the receive buffer, which would turn our close into
/// a TCP reset and hide the alert from the peer), then shut the socket down. Never fails.
/// `counters` is the stream's [`ByteCounters`]: its deadline is moved to `now + budget` so
/// every read/write of the close is bounded even after the trial deadline has passed.
pub fn abort_close(
    conn: &mut dyn HandshakeIo,
    io: &mut dyn crate::transport::ReadWrite,
    counters: &ByteCounters,
    control: Option<&std::net::TcpStream>,
    start: Instant,
    timeout: Duration,
) {
    let budget = remaining_budget(start, timeout).min(ABORT_CLOSE_BOUND);
    counters.set_deadline(Instant::now() + budget);
    let _ = flush_pending(conn, io);
    if let Some(ctl) = control {
        let _ = ctl.shutdown(std::net::Shutdown::Write);
    }
    let deadline = Instant::now() + budget;
    let mut sink = [0u8; 4096];
    while Instant::now() < deadline {
        match io.read(&mut sink) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
    if let Some(ctl) = control {
        let _ = ctl.shutdown(std::net::Shutdown::Both);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remaining_budget_never_zero() {
        let start = Instant::now() - Duration::from_secs(10);
        assert_eq!(
            remaining_budget(start, Duration::from_secs(1)),
            Duration::from_millis(1)
        );
        let fresh = Instant::now();
        assert!(remaining_budget(fresh, Duration::from_secs(5)) > Duration::from_secs(4));
    }
}
