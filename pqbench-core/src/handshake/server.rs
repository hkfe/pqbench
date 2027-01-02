//! `ServerHandshaker` — accepts exactly one connection (DESIGN.md §2.3, §3.6 server procedure).

use std::net::{SocketAddr, TcpListener};
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use super::{
    CLOSE_BOUND, Handshaker, abort_close, coalesced_close_notify_bytes, drain_until_closed,
    drive_handshake, flush_pending, offered_groups, record_negotiation, remaining_budget,
    validate_negotiation, warm_up_crypto,
};
use crate::config::{HandshakeConfig, build_server_config};
use crate::counting::CountingStream;
use crate::delack;
use crate::error::PqbenchError;
use crate::result::{Role, TrialResult, ns, unix_now_ns};
use crate::rto;
use crate::tcpinfo::{read_tcp_info, wait_readable};
use crate::tlp_floor::{FloorRole, FloorState, FloorStream};
use crate::transport::Transport;

/// Binds, announces readiness, serves ONE handshake, closes, and reports.
pub struct ServerHandshaker {
    pub bind: SocketAddr,
    pub config: HandshakeConfig,
    /// One `DIR/<profile>/depth<N>` directory holding `chain.pem` and `leaf.key`.
    pub cert_dir: PathBuf,
    pub transport: Box<dyn Transport>,
    /// Called with the bound address right after `bind()`; `main` prints `READY ip:port`
    /// to stderr and flushes.
    pub ready_sink: Box<dyn Fn(SocketAddr) + Send>,
}

impl ServerHandshaker {
    /// The configuration error to fail the trial with when the arm did not take effect.
    ///
    /// An `rto_low` row that silently ran at the kernel default would poison the comparison, so a
    /// refused `setsockopt` is a hard failure (`config`, exit 2), never a degraded measurement.
    fn arm_failure(&self, result: &TrialResult) -> Option<PqbenchError> {
        if !result.recovery.failed() {
            return None;
        }
        let message = result
            .recovery
            .delack
            .as_ref()
            .and_then(|d| d.error.clone())
            .or_else(|| result.recovery.error.clone())
            .unwrap_or_else(|| "TCP_RTO_MIN_US is not readable".to_string());
        Some(PqbenchError::Config(format!(
            "recovery arm {}: {message}",
            self.config.recovery_arm.as_str()
        )))
    }
}

impl Handshaker for ServerHandshaker {
    fn run(&self) -> Result<TrialResult, PqbenchError> {
        // 1. Anchors.
        let t0 = Instant::now();
        let epoch_start_ns = unix_now_ns();
        let timeout = self.config.timeout;
        let deadline = t0 + timeout;
        let mut result = TrialResult::empty(
            Role::Server,
            self.config.kex,
            &self.config.sni,
            self.transport.name(),
            epoch_start_ns,
        );

        // 2. Configuration and bind (errors here → Err → exit 2, no READY line).
        let (cfg, chain) = build_server_config(self.config.kex, &self.cert_dir)?;
        // The `srv_trailer` arm (DESIGN.md §13.47): the server sends one ack-eliciting 0.5-RTT
        // application-data record (1 byte of plaintext) in its OWN segment right after its first
        // flight, so a lost flight tail shows up at the client as a SACK hole. Every other arm
        // runs the unchanged configuration and `drive_handshake`.
        let trailer = self.config.recovery_arm.sends_srv_trailer();
        let cfg = if trailer {
            let mut c = (*cfg).clone();
            c.send_half_rtt_data = true;
            Arc::new(c)
        } else {
            cfg
        };
        // Pay aws-lc's one-time RNG seeding (~16 ms) here, before READY, so it can never
        // land inside the timed ClientHello -> first-flight window. See `warm_up_crypto`.
        let _crypto_warm_up = warm_up_crypto(cfg.crypto_provider());
        result.kex_groups_offered = offered_groups(cfg.crypto_provider());
        result.peer_cert_chain_bytes = Some(chain.iter().map(|c| c.len() as u64).sum());
        result.cert_chain_len = Some(u32::try_from(chain.len()).unwrap_or(u32::MAX));
        let listener = TcpListener::bind(self.bind)
            .map_err(|e| PqbenchError::Config(format!("bind {} failed: {e}", self.bind)))?;
        let local = listener.local_addr()?;
        // The `rto_low` arm installs its floor on the LISTENING socket, BEFORE accept: accepted
        // sockets inherit it, and only then is the floor already in place when Linux takes the
        // connection's first RTT sample off the SYN/SYN-ACK exchange (see `rto`). `base` and
        // the late-floor `tlp_floor_*` arms and `tail_guard` (client-side) touch nothing here.
        if self.config.recovery_arm.lowers_rto_floor() {
            result.recovery = rto::apply(
                listener.as_raw_fd(),
                self.config.recovery_arm,
                self.config.rto_min_us,
            );
            if let Some(e) = self.arm_failure(&result) {
                return Err(e);
            }
        }
        // `delack_srv` puts the LISTENER in delayed-ACK mode before accept, for the same reason:
        // the first ClientHello segment is usually processed before accept() returns (see
        // `crate::delack`). Every other arm touches nothing here.
        let mut delack = self
            .config
            .recovery_arm
            .delays_server_acks()
            .then(|| delack::apply_listener(listener.as_raw_fd()));
        if let Some(d) = delack.as_ref().filter(|d| d.error.is_some()) {
            return Err(PqbenchError::Config(format!(
                "recovery arm {}: {}",
                self.config.recovery_arm.as_str(),
                d.error.clone().unwrap_or_default()
            )));
        }
        (self.ready_sink)(local);
        result.timestamps.ready_ns = Some(ns(t0.elapsed()));

        // 3. Accept exactly one connection within the budget.
        match wait_readable(listener.as_raw_fd(), remaining_budget(t0, timeout)) {
            Ok(true) => {}
            Ok(false) => return Ok(result.fail(&PqbenchError::Timeout(timeout))),
            Err(e) => return Ok(result.fail(&PqbenchError::Io(e))),
        }
        let (tcp, peer) = match listener.accept() {
            Ok(x) => x,
            Err(e) => return Ok(result.fail(&PqbenchError::from_io(e, timeout))),
        };
        let accept_at = Instant::now();
        drop(listener); // never accept a second connection
        result.timestamps.accept_ns = Some(ns(accept_at - t0));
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
        result.peer_addr = Some(peer.to_string());
        let fd = tcp.as_raw_fd();
        // Confirm the arm on the ACCEPTED socket -- the one that sends the certificate flight, so
        // the one the claim is actually about -- and record the floor IT reports. Normally the
        // value was inherited from the listener and this is just a read; `late_set` records the
        // case where it was not. On `base` this is one read-only getsockopt. Restored in step 5.
        // `tlp_floor_c` is client-only (this is the read-only `apply` path); `tlp_floor_cs` lowers
        // the floor on the accepted socket here, after the SYN exchange (DESIGN.md §13.39), and
        // `FloorStream` restores it when the client's next flight is read. The tail guard is a
        // client-side intervention: on every `tail_guard_X` arm the server runs `X`'s code.
        let floor_state = if self.config.recovery_arm.late_floor_server() {
            let st = FloorState::install(
                fd,
                FloorRole::Server,
                t0,
                self.config.recovery_arm,
                self.config.rto_min_us,
            );
            result.recovery = st.recovery.clone();
            Some(Arc::new(Mutex::new(st)))
        } else {
            if !self.config.recovery_arm.lowers_rto_floor() {
                result.recovery = rto::apply(fd, self.config.recovery_arm, self.config.rto_min_us);
            } else {
                rto::confirm(fd, &mut result.recovery);
            }
            None
        };
        if let Some(mut d) = delack.take() {
            delack::confirm_accepted(fd, &mut d);
            result.recovery.delack = Some(d);
        }
        if let Some(e) = self.arm_failure(&result) {
            if let Some(st) = &floor_state
                && let Ok(mut st) = st.lock()
            {
                st.restore("handshake_end");
                result.recovery = st.recovery.clone();
            }
            return Ok(result.fail(&e));
        }
        let control = tcp.try_clone().ok();
        let counting = CountingStream::new(tcp, t0);
        let counters = counting.counters();
        counters.set_deadline(deadline);
        let mut io = self.transport.wrap(counting)?;
        if let Some(st) = &floor_state {
            io = Box::new(FloorStream::new(io, Arc::clone(st)));
        }
        // Runs after accept (READY was printed long ago), so this stays a trial error (`tls`,
        // exit 1) rather than a configuration error; with the default fragment size rustls
        // cannot actually fail here.
        let mut conn = match rustls::ServerConnection::new(cfg) {
            Ok(c) => c,
            Err(e) => return Ok(result.fail(&PqbenchError::Tls(e))),
        };

        // 4. Handshake.
        let mut trailer_info = None;
        let hs = if trailer {
            // The flight's writes carry MSG_EOR, so the trailer can never be appended to the
            // flight's last skb (`tcp_skb_can_collapse_to`); switched off again after the trailer.
            counters.set_eor(true);
            let mut info = rto::SrvTrailerInfo::default();
            let r = drive_handshake_with_trailer(
                &mut conn, &mut *io, deadline, timeout, &counters, &mut info,
            );
            counters.set_eor(false);
            let (requested, accepted) = counters.eor_counts();
            info.eor_requested_writes = requested;
            info.eor_writes = accepted;
            trailer_info = Some(info);
            r
        } else {
            drive_handshake(&mut conn, &mut *io, deadline, timeout)
        };
        let handshake_end = Instant::now();
        let snap = counters.snapshot();
        result.read_calls = snap.read_calls;
        result.write_calls = snap.write_calls;
        result.timestamps.first_read_ns = snap.first_read_ns;
        result.timestamps.first_write_ns = snap.first_write_ns;
        record_negotiation(&mut result, &conn);
        result.tcp_info = read_tcp_info(fd);
        if let Some(st) = &floor_state
            && let Ok(mut st) = st.lock()
        {
            st.restore("handshake_end");
            result.recovery = st.recovery.clone();
            result.tlp_floor = Some(st.info.clone());
        }
        // Restore the kernel default before the close: the arm is handshake-scoped by design.
        rto::restore(fd, &mut result.recovery);
        result.recovery.srv_trailer = trailer_info;
        if let Err(e) = hs {
            result.bytes_client_to_server = Some(snap.bytes_read);
            result.bytes_server_to_client = Some(snap.bytes_written);
            result.client_hello_bytes = snap.read_before_first_write;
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

        // 5. Metrics. `handshake_ns` starts at the first TLS byte READ (DESIGN §2.5, §13.8):
        // the return of the first read() that delivered data. The first read() is *issued*
        // right after accept and blocks until the ClientHello arrives (RTO-scale under loss),
        // so anchoring on the call time would fold the ClientHello wait into the server value.
        result.timestamps.handshake_end_ns = Some(ns(handshake_end - t0));
        result.handshake_ns = counters
            .first_data_read_at()
            .map(|fr| ns(handshake_end.saturating_duration_since(fr)));
        result.total_ns = Some(ns(handshake_end - accept_at));
        // The client's close_notify may have been read together with its Finished; move it
        // from the handshake count to the post-handshake count (see handshake::coalesced_close_notify_bytes).
        let coalesced = coalesced_close_notify_bytes(&mut conn);
        result.bytes_client_to_server = Some(snap.bytes_read.saturating_sub(coalesced));
        result.bytes_server_to_client = Some(snap.bytes_written);
        result.client_hello_bytes = snap.read_before_first_write;
        result.server_flight_bytes = Some(snap.bytes_written);
        let mut failure: Option<PqbenchError> = None;
        if let Err(e) = validate_negotiation(&conn, self.config.kex) {
            failure = Some(e);
        }

        // 6. Close: wait for the client's close_notify / EOF, then send ours and shut down.
        // The deadline moves to the close bound so every read/write of the close respects it.
        let close_budget = remaining_budget(t0, timeout).min(CLOSE_BOUND);
        counters.set_deadline(Instant::now() + close_budget);
        drain_until_closed(&mut conn, &mut *io, Instant::now() + close_budget);
        conn.send_close_notify();
        let _ = flush_pending(&mut conn, &mut *io);
        if let Some(ctl) = &control {
            let _ = ctl.shutdown(std::net::Shutdown::Both);
        }
        result.timestamps.close_ns = Some(ns(t0.elapsed()));
        let after = counters.snapshot();
        result.post_handshake_bytes_read =
            after.bytes_read.saturating_sub(snap.bytes_read) + coalesced;
        result.post_handshake_bytes_written =
            after.bytes_written.saturating_sub(snap.bytes_written);

        match failure {
            Some(e) => Ok(result.fail(&e)),
            None => {
                result.success = true;
                Ok(result)
            }
        }
    }
}

/// `drive_handshake` for the `srv_trailer` arm: identical I/O, except that right after the first
/// write round (the server's whole first flight, ServerHello..Finished) it queues one byte of
/// half-RTT application data and writes that record in a separate `write()` (TCP_NODELAY is set
/// and the flight's write carried MSG_EOR, so it leaves as its own segment behind the flight),
/// exactly once per connection. `MSG_EOR` is switched off right after the trailer.
fn drive_handshake_with_trailer(
    conn: &mut rustls::ServerConnection,
    io: &mut dyn crate::transport::ReadWrite,
    deadline: Instant,
    budget: std::time::Duration,
    counters: &crate::counting::ByteCounters,
    info: &mut rto::SrvTrailerInfo,
) -> Result<(), PqbenchError> {
    use std::io::Write;
    let map = |e: std::io::Error| PqbenchError::from_io(e, budget);
    let mut wrote = false;
    let mut trailer_sent = false;
    while conn.is_handshaking() {
        if Instant::now() >= deadline {
            return Err(PqbenchError::Timeout(budget));
        }
        while conn.wants_write() {
            if conn.write_tls(io).map_err(map)? > 0 {
                wrote = true;
            }
        }
        io.flush().map_err(map)?;
        if wrote && !trailer_sent {
            trailer_sent = true;
            conn.writer().write_all(&[0u8]).map_err(map)?;
            let mut n = 0;
            while conn.wants_write() {
                n += conn.write_tls(io).map_err(map)?;
            }
            io.flush().map_err(map)?;
            counters.set_eor(false);
            info.records_sent += 1;
            info.bytes_sent += n as u64;
        }
        if !conn.is_handshaking() {
            break;
        }
        if conn.wants_read() {
            let n = conn.read_tls(io).map_err(map)?;
            if n == 0 {
                return Err(map(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "peer closed during the handshake",
                )));
            }
            if let Err(e) = conn.process_new_packets() {
                let _ = conn.write_tls(io);
                return Err(PqbenchError::Tls(e));
            }
        }
    }
    while conn.wants_write() {
        conn.write_tls(io).map_err(map)?;
    }
    io.flush().map_err(map)
}
