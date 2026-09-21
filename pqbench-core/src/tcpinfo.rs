//! Socket introspection: the per-trial kernel TCP summary (`TCP_INFO` on Linux) and a
//! `poll()`-based readiness wait for the accept timeout (DESIGN.md §3.4).
//!
//! # Platforms (DESIGN.md §13.32)
//!
//! **Linux is the measurement platform.** Every published dataset is produced there (the sweep
//! layer needs network namespaces and netem, which exist nowhere else), and only there is the
//! authoritative retransmission counter available. The rest of this module exists so the crate
//! **builds and runs** on a developer's machine — macOS in particular — without pretending to
//! measure what that kernel does not report.
//!
//! | platform | interface | what is reported |
//! |---|---|---|
//! | Linux | `getsockopt(SOL_TCP, TCP_INFO)` → `struct tcp_info` | every field |
//! | Apple (macOS, iOS) | `getsockopt(IPPROTO_TCP, TCP_CONNECTION_INFO)` → `struct tcp_connection_info` | `snd_mss` only; every other field `None` |
//! | anything else POSIX | — | the whole summary is `None` |
//!
//! ## Why Apple reports exactly one field
//!
//! `struct tcp_connection_info` is not a renamed `tcp_info`. Mapping a field across is only honest
//! when the two kernels mean the same thing by it, so each field was decided on its own:
//!
//! * **`snd_mss` ← `tcpi_maxseg`** — MAPPED. Both are the connection's send MSS in bytes. This is
//!   the one field with a faithful equivalent.
//! * **`total_retrans`, `retrans`, `lost`** — `None`. Darwin has **no** retransmitted-*segment*
//!   counter. The nearest field, `tcpi_txretransmitbytes`, counts BYTES; `tcpi_rxretransmitpackets`
//!   counts segments the peer retransmitted to *us*. Dividing bytes by an MSS would invent the
//!   project's single most load-bearing number (DESIGN.md §13.4 makes `tcpi_total_retrans` the
//!   authoritative loss measurement), so it is left absent. **A retransmission count is not
//!   obtainable on Darwin, in principle, and no dataset may be collected there.**
//! * **`snd_cwnd`** — `None`. Linux counts the congestion window in SEGMENTS, Darwin's
//!   `tcpi_snd_cwnd` in BYTES. Same name, different quantity; a silent factor-of-MSS error.
//! * **`rtt_us`, `rttvar_us`, `rto_us`** — `None`. Darwin's `tcpi_srtt` / `tcpi_rttvar` /
//!   `tcpi_rto` are documented in Apple's `netinet/tcp.h` as MILLISECONDS, not the microseconds
//!   these fields are named for, and that header cannot be read from the Linux build host (see
//!   IMPLEMENTATION-NOTES.md). A unit that is only *probably* right would mean a silent 1000×
//!   error in a latency field, which is worse than an absent one.
//! * **`dsack_dups`, `total_rto`, `total_rto_time_ms`, `total_rto_recoveries`** — `None`. These are
//!   Linux `tcp_info` extensions (4.18 and 6.9) with no Darwin counterpart at all.
//!
//! The JSON `tcp_info` block is therefore always PRESENT on Apple, with `null` for everything the
//! kernel does not report. A row from a Mac is recognisable by `total_retrans: null`.
//!
//! On Linux the emitted JSON is byte-identical to the version before this module was made
//! portable: no key was added, renamed or removed, so `SCHEMA_VERSION` stays 2.

use std::os::fd::RawFd;
use std::time::Duration;

/// The subset of the kernel's TCP summary recorded per trial. Retransmit counters are the
/// authoritative loss measurement (the pcap tap sits after the egress qdisc, so dropped
/// frames never appear in captures).
///
/// Every field is optional: `None` means **this kernel did not report it**, and is never a
/// stand-in for zero. On Linux all of them are populated (the four counters at the bottom only on
/// a kernel new enough to have them); see the module docs for what a non-Linux kernel reports.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TcpInfoSummary {
    pub total_retrans: Option<u32>,
    pub lost: Option<u32>,
    pub retrans: Option<u32>,
    pub snd_mss: Option<u32>,
    pub snd_cwnd: Option<u32>,
    pub rtt_us: Option<u32>,
    pub rttvar_us: Option<u32>,
    pub rto_us: Option<u32>,
    /// `tcpi_dsack_dups`: segments the PEER reported back as duplicates via D-SACK, i.e. the
    /// count of retransmissions that turned out to be UNNECESSARY. This is the safety
    /// instrumentation of the `rto_low` recovery arm (see [`crate::rto`]): a lower RTO floor
    /// that merely trades real retransmissions for spurious ones is not an improvement, and
    /// only this counter can rule that out.
    pub dsack_dups: Option<u32>,
    /// `tcpi_total_rto`: how many retransmission TIMEOUTS fired on this connection — the
    /// mechanism outcome of the arm (as opposed to `total_retrans`, which also counts
    /// fast/SACK-driven retransmissions that the RTO floor cannot influence).
    pub total_rto: Option<u32>,
    /// `tcpi_total_rto_time`: milliseconds this connection spent waiting in RTO. The claim under
    /// test is about exactly this quantity.
    pub total_rto_time_ms: Option<u32>,
    /// `tcpi_total_rto_recoveries`: RTO-triggered recovery episodes.
    pub total_rto_recoveries: Option<u32>,
}

/// Read the kernel's TCP summary for `fd`. Returns `None` (never `Err`) on any failure, and on a
/// platform with no supported interface, so a kernel quirk can never fail a trial. Take `fd` with
/// `AsRawFd` BEFORE the stream is boxed.
///
/// A `Some` whose fields are mostly `None` is the honest non-Linux answer; see the module docs.
pub fn read_tcp_info(fd: RawFd) -> Option<TcpInfoSummary> {
    if fd < 0 {
        return None;
    }
    platform::read_tcp_info(fd)
}

/// `getsockopt(fd, SOL_TCP, TCP_INFO)` — the measurement platform.
#[cfg(target_os = "linux")]
mod platform {
    use super::TcpInfoSummary;
    use std::os::fd::RawFd;

    pub(super) fn read_tcp_info(fd: RawFd) -> Option<TcpInfoSummary> {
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
        if rc != 0 {
            return None;
        }
        // The kernel may return a shorter struct on old kernels; tcpi_total_retrans is the deepest
        // MANDATORY field. The recovery-arm counters below sit much deeper (they were added in 4.18
        // and 6.9), so each is gated on its own offset and stays `None` rather than making the whole
        // read fail — a short struct must never cost us total_retrans.
        let needed = std::mem::offset_of!(libc::tcp_info, tcpi_total_retrans) + 4;
        let got = len as usize;
        if got < needed {
            return None;
        }
        let field = |offset: usize, size: usize| offset + size <= got;
        Some(TcpInfoSummary {
            total_retrans: Some(info.tcpi_total_retrans),
            lost: Some(info.tcpi_lost),
            retrans: Some(info.tcpi_retrans),
            snd_mss: Some(info.tcpi_snd_mss),
            snd_cwnd: Some(info.tcpi_snd_cwnd),
            rtt_us: Some(info.tcpi_rtt),
            rttvar_us: Some(info.tcpi_rttvar),
            rto_us: Some(info.tcpi_rto),
            dsack_dups: field(std::mem::offset_of!(libc::tcp_info, tcpi_dsack_dups), 4)
                .then_some(info.tcpi_dsack_dups),
            total_rto: field(std::mem::offset_of!(libc::tcp_info, tcpi_total_rto), 2)
                .then(|| u32::from(info.tcpi_total_rto)),
            total_rto_time_ms: field(std::mem::offset_of!(libc::tcp_info, tcpi_total_rto_time), 4)
                .then_some(info.tcpi_total_rto_time),
            total_rto_recoveries: field(
                std::mem::offset_of!(libc::tcp_info, tcpi_total_rto_recoveries),
                2,
            )
            .then(|| u32::from(info.tcpi_total_rto_recoveries)),
        })
    }
}

/// `getsockopt(fd, IPPROTO_TCP, TCP_CONNECTION_INFO)` — developer machines only. `snd_mss` is the
/// only field with a faithful equivalent; see the module docs for why each other field is refused.
#[cfg(target_vendor = "apple")]
mod platform {
    use super::TcpInfoSummary;
    use std::os::fd::RawFd;

    pub(super) fn read_tcp_info(fd: RawFd) -> Option<TcpInfoSummary> {
        let mut info: libc::tcp_connection_info = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::tcp_connection_info>() as libc::socklen_t;
        // SAFETY: `info` is a valid, writable, zero-initialised tcp_connection_info and `len` holds
        // its size; the kernel writes at most `len` bytes and updates `len`.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_CONNECTION_INFO,
                (&raw mut info).cast::<libc::c_void>(),
                &raw mut len,
            )
        };
        if rc != 0 {
            return None;
        }
        let got = len as usize;
        let field = |offset: usize, size: usize| offset + size <= got;
        // Everything not listed here stays `None`: absent, not zero, and never derived.
        Some(TcpInfoSummary {
            snd_mss: field(
                std::mem::offset_of!(libc::tcp_connection_info, tcpi_maxseg),
                4,
            )
            .then_some(info.tcpi_maxseg),
            ..TcpInfoSummary::default()
        })
    }
}

/// No supported interface: the summary is absent rather than guessed.
#[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
mod platform {
    use super::TcpInfoSummary;
    use std::os::fd::RawFd;

    pub(super) fn read_tcp_info(_fd: RawFd) -> Option<TcpInfoSummary> {
        None
    }
}

/// `poll()` one fd for `POLLIN` with `timeout`. `Ok(true)` = readable, `Ok(false)` = timed out.
/// `EINTR` is retried with the remaining budget. POSIX, so it is the same code on every platform.
pub fn wait_readable(fd: RawFd, timeout: Duration) -> std::io::Result<bool> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        let ms =
            libc::c_int::try_from(remaining.as_millis().min(i32::MAX as u128)).unwrap_or(i32::MAX);
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` is a valid pollfd and nfds is 1.
        let rc = unsafe { libc::poll(&raw mut pfd, 1, ms) };
        if rc > 0 {
            if pfd.revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
                return Err(std::io::Error::other(
                    "poll reported an error on the listener fd",
                ));
            }
            return Ok(true);
        }
        if rc == 0 {
            return Ok(false);
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            if std::time::Instant::now() >= deadline {
                return Ok(false);
            }
            continue;
        }
        return Err(err);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::{TcpListener, TcpStream};
    use std::os::fd::AsRawFd;

    /// A connected loopback socket, and the client half's fd.
    fn connected_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();
        (client, server)
    }

    /// Linux, the measurement platform: every field is populated, including the four counters the
    /// recovery arm's safety check needs.
    #[cfg(target_os = "linux")]
    #[test]
    fn tcp_info_on_connected_socket() {
        let (client, server) = connected_pair();
        let info = read_tcp_info(client.as_raw_fd()).expect("tcp_info");
        assert!(info.snd_mss.expect("snd_mss") > 0);
        assert!(info.snd_cwnd.expect("snd_cwnd") > 0);
        assert_eq!(info.total_retrans, Some(0));
        assert!(info.rtt_us.is_some() && info.rttvar_us.is_some() && info.rto_us.is_some());
        assert!(info.lost.is_some() && info.retrans.is_some());
        // The recovery-arm counters must be PRESENT on this kernel (a `None` here means the
        // safety instrumentation silently is not being collected) and zero on a fresh socket.
        assert_eq!(info.dsack_dups, Some(0), "tcpi_dsack_dups unavailable");
        assert_eq!(info.total_rto, Some(0), "tcpi_total_rto unavailable");
        assert_eq!(
            info.total_rto_time_ms,
            Some(0),
            "tcpi_total_rto_time unavailable"
        );
        assert_eq!(info.total_rto_recoveries, Some(0));
        drop(server);
    }

    /// Off Linux the contract is honesty, not data: whatever the kernel does report, a
    /// retransmission count must NEVER be synthesised (there is no faithful source for one), and
    /// on Apple the block itself must still be there so the JSON shape does not change per OS.
    #[cfg(not(target_os = "linux"))]
    #[test]
    fn tcp_info_off_linux_is_absent_not_invented() {
        let (client, server) = connected_pair();
        let info = read_tcp_info(client.as_raw_fd());
        #[cfg(target_vendor = "apple")]
        {
            let info = info.expect("TCP_CONNECTION_INFO must be readable on a connected socket");
            assert!(
                info.snd_mss.expect("tcpi_maxseg") > 0,
                "snd_mss is the one mapped field"
            );
        }
        if let Some(info) = info {
            for (name, value) in [
                ("total_retrans", info.total_retrans),
                ("lost", info.lost),
                ("retrans", info.retrans),
                ("snd_cwnd", info.snd_cwnd),
                ("rtt_us", info.rtt_us),
                ("rttvar_us", info.rttvar_us),
                ("rto_us", info.rto_us),
                ("dsack_dups", info.dsack_dups),
                ("total_rto", info.total_rto),
                ("total_rto_time_ms", info.total_rto_time_ms),
                ("total_rto_recoveries", info.total_rto_recoveries),
            ] {
                assert_eq!(value, None, "{name} has no faithful equivalent off Linux");
            }
        }
        drop(server);
    }

    #[test]
    fn tcp_info_bad_fd_is_none() {
        assert_eq!(read_tcp_info(-1), None);
        // stdin-like fd that is not a TCP socket
        let f = std::fs::File::open("/dev/null").unwrap();
        assert_eq!(read_tcp_info(f.as_raw_fd()), None);
    }

    #[test]
    fn wait_readable_times_out_and_wakes() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let t = std::time::Instant::now();
        assert!(!wait_readable(listener.as_raw_fd(), Duration::from_millis(50)).unwrap());
        assert!(t.elapsed() >= Duration::from_millis(40));
        let addr = listener.local_addr().unwrap();
        let mut c = TcpStream::connect(addr).unwrap();
        c.write_all(b"x").unwrap();
        assert!(wait_readable(listener.as_raw_fd(), Duration::from_secs(2)).unwrap());
        let (_s, _) = listener.accept().unwrap();
    }
}
