//! The **TLP-only floor** arms `tlp_floor_c` / `tlp_floor_cs` (DESIGN.md §13.39; Spec 2 of
//! docs/swarm/WAVE1-IDEATION.md).
//!
//! # Mechanism (Linux 7.0, upstream tag `v7.0`)
//!
//! One socket option, `TCP_RTO_MIN_US` (`icsk_rto_min`), feeds two timers, and they read it at
//! different moments:
//!
//! * **RTO** — `net/ipv4/tcp_input.c:tcp_rtt_estimator` takes the floor on the connection's FIRST
//!   RTT sample (`rttvar_us = max(mdev_us, tcp_rto_min_us(sk))`, the SYN/SYN-ACK exchange) and
//!   afterwards only lets `rttvar_us` decay a quarter of the way to `mdev_max_us` once per RTT
//!   window (`mdev_max_us` is reset to the live floor at each window rollover).
//!   `tcp_set_rto` / `__tcp_set_rto` then compute `RTO = srtt/8 + rttvar`. A floor lowered after
//!   `connect()` therefore leaves `tcpi_rto` at its base value for the ClientHello round trip
//!   (`rto.rs` measures the slow decay: 204 -> 156 -> 120 ... ms).
//! * **TLP** — `net/ipv4/tcp_output.c:tcp_schedule_loss_probe` recomputes the probe timeout every
//!   time it is armed: `2*SRTT + tcp_rto_min_us(sk)` when exactly ONE packet is outstanding
//!   (`packets_out == 1`, the "delayed-ACK allowance"), `2*SRTT + 2 ms` otherwise, then
//!   `min(that, RTO)`. The floor is read LIVE (since upstream 1c2709cfff1d, first in v6.6; in v6.5
//!   the constant `TCP_RTO_MIN` was added).
//!
//! So a floor installed after `connect()` and before the ClientHello is written moves only the
//! probe: after a partial ACK leaves one ClientHello segment outstanding, `tcp_set_xmit_timer`
//! re-arms the TLP at about `2*SRTT + 8 ms` instead of `min(2*SRTT + 200 ms, RTO)`.
//!
//! # Scope
//!
//! * **Client** (`tlp_floor_c`, `tlp_floor_cs`): installed after `connect()` returns, before the
//!   first TLS byte is written; restored by [`FloorStream`] on the FIRST read that returns server
//!   bytes, i.e. the floor covers exactly the ClientHello flight.
//! * **Server** (`tlp_floor_cs` only): installed on the accepted socket before the first read;
//!   restored on the first read that returns client bytes AFTER the server has written its flight
//!   AND finds `tcpi_unacked == 0`, i.e. the whole flight is cumulatively acknowledged. A read of
//!   the client's compatibility CCS that arrives while part of the flight is still in flight (the
//!   client sends it on the ServerHello, before the certificate has arrived) does NOT restore; the
//!   client's Finished, which can only be sent after the whole flight arrived, does. The kernel's
//!   `tcpi_unacked` at the restore is recorded, so the claim is checked per trial.
//! * A floor still installed when the handshake ends (failure, timeout) is restored there, with
//!   `restore_trigger = "handshake_end"`.
//!
//! Every value the arm relies on is read back and recorded ([`FloorInfo`]): the floor at set and
//! just before the restore, and the kernel's `tcpi_rto` / `tcpi_rttvar` / `tcpi_backoff` at set
//! and at restore. `tcpi_rto` at restore is the decoupling signature the experiment pre-registers
//! (near base under `tlp_floor_c`, `RTT + ~8 ms` under `rto_low`).
//!
//! # Side effect, disclosed
//!
//! `tcp_delack_max(sk)` is `min(icsk_delack_max, rto_min - 1 jiffy)` (upstream bbf80d713fe7), so
//! while the floor is low this socket's own delayed-ACK ceiling is also lowered (7 ms at
//! `CONFIG_HZ=1000`, 4 ms at 250). The client's window is NOT data-free: the server flight's
//! segments arrive (and are ACKed by the kernel) before the userspace `read()` that restores the
//! floor returns, so the capped ceiling applies to those ACKs. Linux is in quick-ACK mode at
//! connection start, so they are normally immediate anyway; any that are delayed are delayed by at
//! most the lower cap. This is a CROSS-PEER effect: on `tlp_floor_cs` the SERVER's lower delack cap
//! applies to its ACKs of the client's ClientHello / CCS, which shortens the ACK the client's TLP
//! and RTO wait for -- part of what `tlp_floor_cs` minus `tlp_floor_c` measures, not only the
//! server's own probe.
//!
//! # Quarter-step on every late-floor trial, disclosed
//!
//! `tcp_rtt_estimator` resets `mdev_max_us` to the LIVE floor at each RTT-window rollover. The
//! client's first rollover is the ACK of the ClientHello, which the kernel processes while the
//! floor is still low (the restore waits for the userspace read of the server flight), so
//! `mdev_max_us = floor`; the NEXT rollover (the ACK of the client's CCS/Finished) then always
//! takes one quarter-step: `rttvar -= (rttvar - floor) / 4`, e.g. 200 -> 152 ms, RTO ~153 ms at
//! 0 ms RTT. `tlp_floor_c` is therefore "TLP floor on the ClientHello flight + one RTO quarter-step
//! on the client's later flights"; `at_restore.rto_us` (before that ACK) is unaffected, while
//! `tcp_info.rto_us` at handshake end reflects whether that ACK raced ahead of the final read. The
//! server on `tlp_floor_cs` can take the same step BEFORE its restore (its flight-completing ACK is
//! processed while the floor is low), which is why `at_set` is recorded on both peers.
//!
//! # HelloRetryRequest
//!
//! A HelloRetryRequest would be the server's first write, and the second ClientHello the read that
//! restores the server floor, before the real flight. pqbench never sends HRR (the client always
//! offers a key share for the configured group); `handshake::validate` fails any HRR handshake
//! (`hello_retry_request`) and the pcap `HRR` guard flags it, so no such trial is analysed.

use std::io::{self, Read, Write};
use std::os::fd::RawFd;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crate::result::ns;
use crate::rto::{self, RecoveryInfo};
use crate::transport::ReadWrite;

/// The kernel timer state the arm records at set and at restore (Linux `struct tcp_info`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TimerState {
    /// `tcpi_rto`: the retransmission timeout in force, us.
    pub rto_us: Option<u32>,
    /// `tcpi_rttvar`: the variance term the floor bounds, us.
    pub rttvar_us: Option<u32>,
    /// `tcpi_rtt`: smoothed RTT, us.
    pub srtt_us: Option<u32>,
    /// `tcpi_backoff`: exponential backoff count (non-zero only after an RTO fired).
    pub backoff: Option<u32>,
    /// `tcpi_unacked`: segments sent and not yet cumulatively acknowledged.
    pub unacked: Option<u32>,
}

/// Read [`TimerState`] off `fd`. All `None` off Linux (the arm cannot run there anyway).
pub fn read_timer_state(fd: RawFd) -> TimerState {
    platform::read_timer_state(fd)
}

#[cfg(target_os = "linux")]
mod platform {
    use super::TimerState;
    use std::os::fd::RawFd;

    pub(super) fn read_timer_state(fd: RawFd) -> TimerState {
        if fd < 0 {
            return TimerState::default();
        }
        let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
        // SAFETY: `info` is a valid, writable, zero-initialised tcp_info and `len` holds its size;
        // the kernel writes at most `len` bytes and updates `len`.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_TCP,
                libc::TCP_INFO,
                (&raw mut info).cast::<libc::c_void>(),
                &raw mut len,
            )
        };
        let needed = std::mem::offset_of!(libc::tcp_info, tcpi_rttvar) + 4;
        if rc != 0 || (len as usize) < needed {
            return TimerState::default();
        }
        TimerState {
            rto_us: Some(info.tcpi_rto),
            rttvar_us: Some(info.tcpi_rttvar),
            srtt_us: Some(info.tcpi_rtt),
            backoff: Some(u32::from(info.tcpi_backoff)),
            unacked: Some(info.tcpi_unacked),
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod platform {
    use super::TimerState;
    use std::os::fd::RawFd;

    pub(super) fn read_timer_state(_fd: RawFd) -> TimerState {
        TimerState::default()
    }
}

/// Which side of the handshake a [`FloorStream`] sits on; decides when the floor goes back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FloorRole {
    /// Restore on the first read that returns server bytes.
    Client,
    /// Restore on the first read that returns client bytes after the first write (the flight)
    /// and finds the flight fully acknowledged (`tcpi_unacked == 0`).
    Server,
}

/// The audit trail of one socket's late floor (`TrialResult.tlp_floor`; `None` when this process
/// installed no late floor).
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FloorInfo {
    /// Kernel timer state right after the floor was installed (client: after `connect()`, before
    /// the ClientHello; server: right after `accept()`).
    pub at_set: TimerState,
    /// `getsockopt(TCP_RTO_MIN_US)` immediately BEFORE the restore: proves the floor was still
    /// low for the whole window.
    pub floor_before_restore_us: Option<u32>,
    /// Kernel timer state immediately before the restore. `at_restore.rto_us` is the decoupling
    /// signature (H2): near base on `tlp_floor_c`.
    pub at_restore: TimerState,
    /// When the floor was put back, ns since the process anchor `t0` (same base as
    /// `timestamps.*`).
    pub restore_ns: Option<u64>,
    /// `first_server_bytes` (client) | `client_flight` (server) | `handshake_end` (fallback: the
    /// handshake ended with the floor still installed).
    pub restore_trigger: Option<String>,
}

/// Shared state of a [`FloorStream`]: the handshaker keeps one clone and reads it afterwards.
#[derive(Debug)]
pub struct FloorState {
    fd: RawFd,
    role: FloorRole,
    t0: Instant,
    /// The `RecoveryInfo` of [`rto::apply_late`]; `restored_us` is filled by the restore.
    pub recovery: RecoveryInfo,
    pub info: FloorInfo,
    wrote: bool,
}

impl FloorState {
    /// Install the late floor on `fd` (via [`rto::apply_late`]) and record the timer state.
    /// Check `recovery.failed()` before using the socket.
    pub fn install(
        fd: RawFd,
        role: FloorRole,
        t0: Instant,
        arm: rto::RecoveryArm,
        floor_us: u32,
    ) -> Self {
        let recovery = rto::apply_late(fd, arm, floor_us);
        let info = FloorInfo {
            at_set: read_timer_state(fd),
            ..FloorInfo::default()
        };
        Self {
            fd,
            role,
            t0,
            recovery,
            info,
            wrote: false,
        }
    }

    /// Whether the floor is still installed (set, and not yet restored).
    pub fn armed(&self) -> bool {
        self.recovery.applied_us.is_some() && self.recovery.restored_us.is_none()
    }

    /// Put the default back now, recording why and the kernel state just before it.
    pub fn restore(&mut self, trigger: &str) {
        if !self.armed() {
            return;
        }
        self.info.floor_before_restore_us = rto::read_rto_min_us(self.fd);
        self.info.at_restore = read_timer_state(self.fd);
        rto::restore(self.fd, &mut self.recovery);
        self.info.restore_ns = Some(ns(self.t0.elapsed()));
        self.info.restore_trigger = Some(trigger.to_string());
    }

    fn on_read(&mut self, n: usize) {
        if n == 0 || !self.armed() {
            return;
        }
        match self.role {
            FloorRole::Client => self.restore("first_server_bytes"),
            FloorRole::Server if self.wrote && read_timer_state(self.fd).unacked == Some(0) => {
                self.restore("client_flight");
            }
            FloorRole::Server => {}
        }
    }
}

/// A pass-through `Read + Write` layer between rustls and the transport that restores the late
/// floor at the scope boundary (see the module docs). Adds no syscall to the data path except the
/// restore itself (two `getsockopt(TCP_INFO/TCP_RTO_MIN_US)`, one `setsockopt`, one read-back),
/// which runs once, after the triggering `read()` has returned.
pub struct FloorStream {
    inner: Box<dyn ReadWrite>,
    state: Arc<Mutex<FloorState>>,
}

impl FloorStream {
    pub fn new(inner: Box<dyn ReadWrite>, state: Arc<Mutex<FloorState>>) -> Self {
        Self { inner, state }
    }
}

impl Read for FloorStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if let Ok(mut st) = self.state.lock() {
            st.on_read(n);
        }
        Ok(n)
    }
}

impl Write for FloorStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        if n > 0
            && let Ok(mut st) = self.state.lock()
        {
            st.wrote = true;
        }
        Ok(n)
    }

    fn write_vectored(&mut self, bufs: &[io::IoSlice<'_>]) -> io::Result<usize> {
        let n = self.inner.write_vectored(bufs)?;
        if n > 0
            && let Ok(mut st) = self.state.lock()
        {
            st.wrote = true;
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rto::{DEFAULT_RTO_MIN_US, RecoveryArm};
    use std::net::{TcpListener, TcpStream};
    use std::os::fd::AsRawFd;

    fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        (client, server)
    }

    #[test]
    fn arm_predicates_are_disjoint_from_rto_low() {
        for arm in [RecoveryArm::TlpFloorC, RecoveryArm::TlpFloorCS] {
            assert!(!arm.lowers_rto_floor(), "{arm:?} must connect like base");
            assert!(arm.late_floor_client());
        }
        assert!(!RecoveryArm::TlpFloorC.late_floor_server());
        assert!(RecoveryArm::TlpFloorCS.late_floor_server());
        for arm in [RecoveryArm::Base, RecoveryArm::RtoLow] {
            assert!(!arm.late_floor_client() && !arm.late_floor_server());
        }
        assert_eq!(RecoveryArm::TlpFloorC.as_str(), "tlp_floor_c");
        assert_eq!(RecoveryArm::TlpFloorCS.as_str(), "tlp_floor_cs");
        for arm in [RecoveryArm::TlpFloorC, RecoveryArm::TlpFloorCS] {
            let json = serde_json::to_string(&arm).unwrap();
            assert_eq!(json, format!("\"{}\"", arm.as_str()));
        }
    }

    /// Client role: the floor is low after install, still low after a write, and back to the
    /// default after the first read that returned bytes; a second read changes nothing.
    #[cfg(target_os = "linux")]
    #[test]
    fn client_floor_is_restored_on_first_server_bytes() {
        let (client, mut server) = pair();
        let fd = client.as_raw_fd();
        let st = FloorState::install(
            fd,
            FloorRole::Client,
            Instant::now(),
            RecoveryArm::TlpFloorC,
            DEFAULT_RTO_MIN_US,
        );
        assert!(!st.recovery.failed(), "{:?}", st.recovery.error);
        assert_eq!(st.recovery.applied_us, Some(DEFAULT_RTO_MIN_US));
        assert_eq!(st.recovery.default_us, Some(200_000));
        assert!(!st.recovery.late_set);
        // the RTO was seeded under the default floor by the SYN exchange: still ~200 ms
        assert!(st.info.at_set.rto_us.unwrap() >= 200_000);
        let state = Arc::new(Mutex::new(st));
        let mut s = FloorStream::new(Box::new(client), Arc::clone(&state));
        s.write_all(b"hello").unwrap();
        assert_eq!(rto::read_rto_min_us(fd), Some(DEFAULT_RTO_MIN_US));
        let mut buf = [0u8; 5];
        server.read_exact(&mut buf).unwrap();
        server.write_all(b"world").unwrap();
        let mut got = [0u8; 5];
        s.read_exact(&mut got).unwrap();
        assert_eq!(rto::read_rto_min_us(fd), Some(200_000), "restored");
        let st = state.lock().unwrap();
        assert_eq!(st.recovery.restored_us, Some(200_000));
        assert_eq!(st.info.floor_before_restore_us, Some(DEFAULT_RTO_MIN_US));
        assert_eq!(
            st.info.restore_trigger.as_deref(),
            Some("first_server_bytes")
        );
        assert!(st.info.restore_ns.is_some());
        // the decoupling signature: the RTO at restore is still near the base value
        assert!(
            st.info.at_restore.rto_us.unwrap() >= 150_000,
            "{:?}",
            st.info
        );
        assert!(!st.armed());
    }

    /// Server role: a read BEFORE the first write (the ClientHello) keeps the floor; the first
    /// read after a write (the client's Finished) restores it.
    #[cfg(target_os = "linux")]
    #[test]
    fn server_floor_is_held_until_the_client_flight_after_its_own() {
        let (mut client, server) = pair();
        let fd = server.as_raw_fd();
        let st = FloorState::install(
            fd,
            FloorRole::Server,
            Instant::now(),
            RecoveryArm::TlpFloorCS,
            DEFAULT_RTO_MIN_US,
        );
        assert!(!st.recovery.failed());
        let state = Arc::new(Mutex::new(st));
        let mut s = FloorStream::new(Box::new(server), Arc::clone(&state));
        client.write_all(b"CH").unwrap();
        let mut buf = [0u8; 2];
        s.read_exact(&mut buf).unwrap();
        assert_eq!(
            rto::read_rto_min_us(fd),
            Some(DEFAULT_RTO_MIN_US),
            "a read before the flight must not restore"
        );
        s.write_all(b"FLIGHT").unwrap();
        let mut fl = [0u8; 6];
        client.read_exact(&mut fl).unwrap();
        client.write_all(b"FIN").unwrap();
        let mut fin = [0u8; 3];
        s.read_exact(&mut fin).unwrap();
        assert_eq!(rto::read_rto_min_us(fd), Some(200_000));
        let st = state.lock().unwrap();
        assert_eq!(st.info.restore_trigger.as_deref(), Some("client_flight"));
        assert_eq!(
            st.info.at_restore.unacked,
            Some(0),
            "flight ACKed: {:?}",
            st.info
        );
    }

    /// The fallback: a floor still installed at handshake end is restored there, once.
    #[cfg(target_os = "linux")]
    #[test]
    fn fallback_restore_at_handshake_end_is_idempotent() {
        let (client, _server) = pair();
        let fd = client.as_raw_fd();
        let mut st = FloorState::install(
            fd,
            FloorRole::Client,
            Instant::now(),
            RecoveryArm::TlpFloorC,
            DEFAULT_RTO_MIN_US,
        );
        st.restore("handshake_end");
        assert_eq!(rto::read_rto_min_us(fd), Some(200_000));
        assert_eq!(st.info.restore_trigger.as_deref(), Some("handshake_end"));
        let before = st.info.clone();
        st.restore("handshake_end");
        assert_eq!(st.info, before, "second restore is a no-op");
        // and rto::restore on the record is a no-op too (the handshaker calls it at the end)
        rto::restore(fd, &mut st.recovery);
        assert_eq!(st.recovery.restored_us, Some(200_000));
        assert!(st.recovery.error.is_none());
    }

    /// Off Linux the late floor cannot be installed: it must surface as a failure (exit 2), never
    /// as a silently unchanged socket.
    #[cfg(not(target_os = "linux"))]
    #[test]
    fn late_floor_fails_loudly_off_linux() {
        let (client, _server) = pair();
        let st = FloorState::install(
            client.as_raw_fd(),
            FloorRole::Client,
            Instant::now(),
            RecoveryArm::TlpFloorC,
            DEFAULT_RTO_MIN_US,
        );
        assert!(st.recovery.failed());
        assert!(!st.armed());
    }
}
