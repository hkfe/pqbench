//! Linux-only socket introspection: `TCP_INFO` via `getsockopt` and a `poll()`-based
//! readiness wait for the accept timeout (DESIGN.md §3.4).

use std::os::fd::RawFd;
use std::time::Duration;

/// The subset of `struct tcp_info` recorded per trial. Retransmit counters are the
/// authoritative loss measurement (the pcap tap sits after the egress qdisc, so dropped
/// frames never appear in captures).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TcpInfoSummary {
    pub total_retrans: u32,
    pub lost: u32,
    pub retrans: u32,
    pub snd_mss: u32,
    pub snd_cwnd: u32,
    pub rtt_us: u32,
    pub rttvar_us: u32,
    pub rto_us: u32,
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

/// `getsockopt(fd, SOL_TCP, TCP_INFO)`. Returns `None` (never `Err`) on any failure so a
/// kernel quirk can never fail a trial. Take `fd` with `AsRawFd` BEFORE the stream is boxed.
pub fn read_tcp_info(fd: RawFd) -> Option<TcpInfoSummary> {
    if fd < 0 {
        return None;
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
        total_retrans: info.tcpi_total_retrans,
        lost: info.tcpi_lost,
        retrans: info.tcpi_retrans,
        snd_mss: info.tcpi_snd_mss,
        snd_cwnd: info.tcpi_snd_cwnd,
        rtt_us: info.tcpi_rtt,
        rttvar_us: info.tcpi_rttvar,
        rto_us: info.tcpi_rto,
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

/// `poll()` one fd for `POLLIN` with `timeout`. `Ok(true)` = readable, `Ok(false)` = timed out.
/// `EINTR` is retried with the remaining budget.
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

    #[test]
    fn tcp_info_on_connected_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();
        let info = read_tcp_info(client.as_raw_fd()).expect("tcp_info");
        assert!(info.snd_mss > 0);
        assert!(info.snd_cwnd > 0);
        assert_eq!(info.total_retrans, 0);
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
