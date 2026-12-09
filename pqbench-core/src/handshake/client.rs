//! `ClientHandshaker` — the measuring side (DESIGN.md §3.6, client procedure).

use std::net::{SocketAddr, TcpStream};
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use rustls::pki_types::ServerName;

use super::{
    CLOSE_BOUND, Handshaker, abort_close, drain_until_closed, drive_handshake, flush_pending,
    offered_groups, record_negotiation, remaining_budget, validate_negotiation, warm_up_crypto,
};
use crate::config::{HandshakeConfig, build_client_config};
use crate::counting::CountingStream;
use crate::error::PqbenchError;
use crate::result::{Role, TrialResult, ns, unix_now_ns};
use crate::rto;
use crate::tail_guard::{GuardInfo, GuardStream};
use crate::tcpinfo::read_tcp_info;
use crate::tlp_floor::{FloorRole, FloorState, FloorStream};
use crate::transport::Transport;

/// Connects, handshakes once, closes, and reports.
pub struct ClientHandshaker {
    pub connect: SocketAddr,
    pub config: HandshakeConfig,
    /// `ca.pem` of the `(profile, depth)` directory the server uses.
    pub ca: PathBuf,
    pub transport: Box<dyn Transport>,
}

impl ClientHandshaker {
    /// Validate `--sni`: must be a DNS name (an IP literal would suppress SNI and change the
    /// ClientHello size).
    pub fn server_name(sni: &str) -> Result<ServerName<'static>, PqbenchError> {
        let name = ServerName::try_from(sni.to_string())?;
        match name {
            ServerName::DnsName(_) => Ok(name),
            _ => Err(PqbenchError::Config(format!(
                "--sni must be a DNS name, got IP literal {sni}"
            ))),
        }
    }

    /// The configuration error to fail the trial with when the arm did not take effect.
    ///
    /// An `rto_low` row that silently ran at the kernel default would poison the comparison, so a
    /// refused `setsockopt` is a hard failure (exit 2, `config`), never a degraded measurement.
    fn arm_failure(&self, result: &TrialResult) -> Option<PqbenchError> {
        if !result.recovery.failed() {
            return None;
        }
        let message = result
            .recovery
            .error
            .clone()
            .unwrap_or_else(|| "TCP_RTO_MIN_US is not readable".to_string());
        Some(PqbenchError::Config(format!(
            "recovery arm {}: {message}",
            self.config.recovery_arm.as_str()
        )))
    }
}

impl Handshaker for ClientHandshaker {
    fn run(&self) -> Result<TrialResult, PqbenchError> {
        // 1. Anchors.
        let t0 = Instant::now();
        let epoch_start_ns = unix_now_ns();
        let timeout = self.config.timeout;
        let deadline = t0 + timeout;
        let mut result = TrialResult::empty(
            Role::Client,
            self.config.kex,
            &self.config.sni,
            self.transport.name(),
            epoch_start_ns,
        );

        // 2. Configuration (errors here are `Err` → exit 2 / config).
        let server_name = Self::server_name(&self.config.sni)?;
        let cfg = build_client_config(
            self.config.kex,
            &self.ca,
            self.config.client_hello_extra,
            self.config.fallback_x25519,
        )?;
        // Explicit one-time crypto warm-up before anything timed (see `warm_up_crypto`).
        let _crypto_warm_up = warm_up_crypto(cfg.crypto_provider());
        result.kex_groups_offered = offered_groups(cfg.crypto_provider());
        // ClientConnection::new queues the ClientHello before we connect. It runs before any
        // connection exists, so a rustls error here is a configuration error (exit 2).
        let mut conn =
            rustls::ClientConnection::new(cfg, server_name).map_err(PqbenchError::config_tls)?;

        // 3. TCP connect, measured separately, bounded by what is left of the trial budget.
        //    The `rto_low` arm needs its floor installed BEFORE the SYN exchange (that is where
        //    Linux takes the connection's first RTT sample, and the floor bounds the variance term
        //    it seeds -- see `rto`), so that arm creates the socket itself. `base` (and the
        //    `tlp_floor_*` arms, which install their floor only after connect() returns, and
        //    `tail_guard`, which leaves the floor alone) keeps `TcpStream::connect_timeout`
        //    untouched: the control is the code that ran before.
        let connect_start = Instant::now();
        result.timestamps.connect_start_ns = Some(ns(connect_start - t0));
        let tcp = if !self.config.recovery_arm.lowers_rto_floor() {
            match TcpStream::connect_timeout(&self.connect, remaining_budget(t0, timeout)) {
                Ok(s) => s,
                Err(e) => return Ok(result.fail(&PqbenchError::from_io(e, timeout))),
            }
        } else {
            match rto::connect_with_floor(
                &self.connect,
                remaining_budget(t0, timeout),
                self.config.recovery_arm,
                self.config.rto_min_us,
            ) {
                Ok((s, info)) => {
                    result.recovery = info;
                    if let Some(e) = self.arm_failure(&result) {
                        return Ok(result.fail(&e));
                    }
                    s
                }
                Err(e) => return Ok(result.fail(&PqbenchError::from_io(e, timeout))),
            }
        };
        let connect_end = Instant::now();
        result.timestamps.connect_end_ns = Some(ns(connect_end - t0));
        result.tcp_connect_ns = Some(ns(connect_end - connect_start));

        // 4. Socket setup and layering.
        let setup = (|| -> Result<(), std::io::Error> {
            tcp.set_nodelay(true)?;
            // Upper bound only; the counting stream re-arms both timeouts to the remaining
            // budget before every read/write (see `ByteCounters::set_deadline`).
            let rem = remaining_budget(t0, timeout);
            tcp.set_read_timeout(Some(rem))?;
            tcp.set_write_timeout(Some(rem))?;
            Ok(())
        })();
        if let Err(e) = setup {
            return Ok(result.fail(&PqbenchError::Io(e)));
        }
        result.local_addr = tcp.local_addr().ok().map(|a| a.to_string());
        result.peer_addr = tcp.peer_addr().ok().map(|a| a.to_string());
        let fd = tcp.as_raw_fd();
        // Confirm the arm on the socket the handshake will run on, before any TLS byte moves, and
        // record the floor IT reports (step 6 puts the default back). On `base` this is one
        // read-only getsockopt and nothing else, so no socket state changes on the control arm.
        //
        // The `tlp_floor_*` arms (DESIGN.md §13.39) connected exactly like `base`; THEIR floor is
        // installed here, after the SYN exchange and before the first TLS byte, on purpose: the RTO
        // estimator has already latched the default, the tail loss probe reads the floor live.
        let floor_state = if self.config.recovery_arm.late_floor_client() {
            let st = FloorState::install(
                fd,
                FloorRole::Client,
                t0,
                self.config.recovery_arm,
                self.config.rto_min_us,
            );
            result.recovery = st.recovery.clone();
            Some(Arc::new(Mutex::new(st)))
        } else {
            if self.config.recovery_arm.lowers_rto_floor() {
                rto::confirm(fd, &mut result.recovery);
            } else {
                // base, and the arms whose intervention is not on the client's socket (`ack_hold`:
                // tc on the server veth; `delack_srv`: the server's socket): the control's
                // read-only path, with the arm's name recorded.
                result.recovery = rto::apply(fd, self.config.recovery_arm, self.config.rto_min_us);
            }
            None
        };
        if let Some(e) = self.arm_failure(&result) {
            if let Some(st) = &floor_state
                && let Ok(mut st) = st.lock()
            {
                st.restore("handshake_end");
                result.recovery = st.recovery.clone();
            }
            return Ok(result.fail(&e));
        }
        // A dup of the socket to shut it down after the stream is boxed.
        let control = tcp.try_clone().ok();
        let counting = CountingStream::new(tcp, t0);
        let counters = counting.counters();
        counters.set_deadline(deadline);
        let mut io = self.transport.wrap(counting)?;
        // The late floor goes back on the first read that returns server bytes (`FloorStream`), so
        // it covers the ClientHello flight and nothing after it.
        if let Some(st) = &floor_state {
            io = Box::new(FloorStream::new(io, Arc::clone(st)));
        }
        // The tail guard (DESIGN.md §13.42) sits between rustls and the transport (outside the late
        // floor's read hook, which it passes through): it follows the ClientHello with the guard
        // record(s), each its own end-of-record write, and drops rustls's own compatibility CCS.
        // Every arm without a layer talks to the transport directly, so the control's byte stream
        // and syscalls are untouched.
        let guard_info = if self.config.recovery_arm.sends_tail_guard() {
            let info = Arc::new(Mutex::new(GuardInfo::default()));
            io = Box::new(GuardStream::new(
                io,
                Arc::clone(&counters),
                self.config.tail_guard_variant,
                Arc::clone(&info),
            ));
            Some(info)
        } else {
            None
        };

        // 5. Handshake.
        let hs = drive_handshake(&mut conn, &mut *io, deadline, timeout);
        let handshake_end = Instant::now();
        let snap = counters.snapshot();
        result.tail_guard = guard_info
            .as_ref()
            .and_then(|i| i.lock().ok().map(|g| g.clone()));
        // `written_before_first_read` includes the guard (it is written before the first read);
        // take it out so `client_hello_bytes` keeps meaning "the ClientHello" in every arm.
        let guard_bytes = result.tail_guard.as_ref().map_or(0, |g| g.bytes_sent);
        let client_hello_bytes = snap
            .written_before_first_read
            .map(|w| w.saturating_sub(guard_bytes));
        result.read_calls = snap.read_calls;
        result.write_calls = snap.write_calls;
        result.timestamps.first_write_ns = snap.first_write_ns;
        result.timestamps.first_read_ns = snap.first_read_ns;
        record_negotiation(&mut result, &conn);
        result.tcp_info = read_tcp_info(fd);
        // A late floor still installed here (the handshake failed before any server byte) goes
        // back now; the normal case restored it on the first server bytes already.
        if let Some(st) = &floor_state
            && let Ok(mut st) = st.lock()
        {
            st.restore("handshake_end");
            result.recovery = st.recovery.clone();
            result.tlp_floor = Some(st.info.clone());
        }
        // Put the kernel default back before anything downstream (the close, and every byte
        // after it) can be affected by the arm. Read AFTER tcp_info so `rto_us` is the value
        // the handshake actually ran with. Idempotent for the late floor (already restored).
        rto::restore(fd, &mut result.recovery);
        if let Err(e) = hs {
            // Keep whatever was measured (partial byte counts are informative on failure) and
            // close gracefully so the peer sees our alert rather than a reset.
            result.bytes_client_to_server = Some(snap.bytes_written);
            result.bytes_server_to_client = Some(snap.bytes_read);
            result.client_hello_bytes = client_hello_bytes;
            abort_close(
                &mut conn,
                &mut *io,
                &counters,
                control.as_ref(),
                t0,
                timeout,
            );
            return Ok(result.fail(&e));
        }

        // 6. Metrics.
        result.timestamps.handshake_end_ns = Some(ns(handshake_end - t0));
        result.handshake_ns = counters
            .first_write_at()
            .map(|fw| ns(handshake_end.saturating_duration_since(fw)));
        result.total_ns = Some(ns(handshake_end - connect_start));
        result.bytes_client_to_server = Some(snap.bytes_written);
        result.bytes_server_to_client = Some(snap.bytes_read);
        result.client_hello_bytes = client_hello_bytes;
        // Total bytes read during the handshake == the server's first flight exactly: the
        // client's CCS may be written mid-flight (so "before second write" undercounts), and
        // the server sends nothing else before our Finished (tickets are disabled).
        result.server_flight_bytes = Some(snap.bytes_read);
        if let Some(chain) = conn.peer_certificates() {
            result.peer_cert_chain_bytes = Some(chain.iter().map(|c| c.len() as u64).sum());
            result.cert_chain_len = Some(u32::try_from(chain.len()).unwrap_or(u32::MAX));
        }

        // 7. Validation. A tail-guard trial whose guard did not go out as configured is a
        // configuration failure (exit 2), exactly like an RTO floor the kernel refused: a
        // treatment row that silently ran as the control would poison the comparison.
        let mut failure: Option<PqbenchError> = None;
        if let Err(e) = validate_negotiation(&conn, self.config.kex) {
            failure = Some(e);
        }
        if let Some(g) = result.tail_guard.as_ref().filter(|g| g.failed()) {
            failure.get_or_insert_with(|| {
                PqbenchError::Config(format!(
                    "recovery arm {}: tail guard {}: {}",
                    self.config.recovery_arm.as_str(),
                    g.variant.as_str(),
                    g.failure_message()
                ))
            });
        }

        // 8. Close: send close_notify, drain the server's, bounded by min(remaining, 2 s).
        // The deadline moves to the close bound so every read/write of the close respects it.
        let close_budget = remaining_budget(t0, timeout).min(CLOSE_BOUND);
        counters.set_deadline(Instant::now() + close_budget);
        conn.send_close_notify();
        let _ = flush_pending(&mut conn, &mut *io);
        drain_until_closed(&mut conn, &mut *io, Instant::now() + close_budget);
        if let Some(ctl) = &control {
            let _ = ctl.shutdown(std::net::Shutdown::Both);
        }
        let close_at = Instant::now();
        result.timestamps.close_ns = Some(ns(close_at - t0));
        let after = counters.snapshot();
        result.post_handshake_bytes_read = after.bytes_read.saturating_sub(snap.bytes_read);
        result.post_handshake_bytes_written =
            after.bytes_written.saturating_sub(snap.bytes_written);

        // 9.
        match failure {
            Some(e) => Ok(result.fail(&e)),
            None => {
                result.success = true;
                Ok(result)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sni_must_be_dns_name() {
        assert!(ClientHandshaker::server_name("pqbench.local").is_ok());
        let e = ClientHandshaker::server_name("10.0.0.2").unwrap_err();
        assert_eq!(e.kind(), "config");
        let e = ClientHandshaker::server_name("not a name!").unwrap_err();
        assert_eq!(e.kind(), "config");
    }
}
