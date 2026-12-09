//! The `delack_srv` arm: the SERVER's socket in stock delayed-ACK mode (`TCP_QUICKACK = 0`).
//!
//! This is the baseline the `ack_hold` arm must beat (DESIGN.md §13.40,
//! docs/swarm/WAVE1-IDEATION.md Spec 1, H3). Linux quick-ACKs the first data a connection
//! receives (`tcp_event_data_recv` -> `tcp_incr_quickack`), so the server ACKs the first
//! ClientHello segment at once. `setsockopt(TCP_QUICKACK, 0)` enters "pingpong" mode, in which
//! `tcp_in_quickack_mode()` is false and that ACK waits for the delayed-ACK timer instead
//! (`tcp_send_delayed_ack`: ato = TCP_ATO_MIN = 40 ms, capped at max(srtt, 4 ms)), unless the
//! second segment or the server's own flight arrives first and carries the ACK.
//!
//! # Where it is set, and why twice
//!
//! The first ClientHello segment arrives together with the client's handshake-completing ACK (the
//! client sends both back to back), so it is processed in softirq context, very likely BEFORE the
//! server's `accept()` returns to user space. A `TCP_QUICKACK = 0` issued only on the accepted
//! socket would usually come too late. The option is therefore set on the LISTENING socket before
//! `accept`, and the child socket's pingpong state is copied from the listener when the kernel
//! clones it (`sk_clone_lock` copies the whole sock; `inet_csk_clone_lock` does not reset
//! `icsk_ack`). Whether this kernel really propagates it is not assumed: [`DelackInfo`] records
//! `getsockopt(TCP_QUICKACK)` on the accepted socket BEFORE it is set again there
//! (`inherited`), and the pcap is the final arbiter (the ACK of segment 1 must be late).
//!
//! `TCP_QUICKACK` is Linux-only. Elsewhere the arm reports an `Unsupported` error and the trial
//! fails as a configuration error (exit 2), never a silent `base` measurement.

use std::os::fd::RawFd;

/// What the `delack_srv` arm did to the server's sockets.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DelackInfo {
    /// `setsockopt(TCP_QUICKACK, 0)` succeeded on the listening socket.
    pub listener_set: bool,
    /// `getsockopt(TCP_QUICKACK)` on the ACCEPTED socket before anything was written to it:
    /// `Some(true)` = it was already in delayed-ACK mode, i.e. inherited from the listener.
    pub inherited: Option<bool>,
    /// `getsockopt(TCP_QUICKACK)` on the accepted socket after the (re)set: `Some(true)` = the
    /// handshake ran in delayed-ACK mode from that point on.
    pub accepted_delack: Option<bool>,
    /// The first failure, if any (the trial then fails as a configuration error).
    pub error: Option<String>,
}

/// `getsockopt(fd, IPPROTO_TCP, TCP_QUICKACK)` mapped to "in delayed-ACK (pingpong) mode".
/// Linux reports `!inet_csk_in_pingpong_mode(sk)`, so 0 means delayed ACKs. `None` on failure.
#[cfg(target_os = "linux")]
pub fn read_delack(fd: RawFd) -> Option<bool> {
    if fd < 0 {
        return None;
    }
    let mut value: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `value` is a valid, writable c_int and `len` holds its size.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_QUICKACK,
            (&raw mut value).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return None;
    }
    Some(value == 0)
}

#[cfg(not(target_os = "linux"))]
pub fn read_delack(_fd: RawFd) -> Option<bool> {
    None
}

/// `setsockopt(fd, IPPROTO_TCP, TCP_QUICKACK, 0)`: enter delayed-ACK (pingpong) mode.
#[cfg(target_os = "linux")]
pub fn set_delack(fd: RawFd) -> std::io::Result<()> {
    let value: libc::c_int = 0;
    // SAFETY: `value` is a valid, initialised c_int and the length passed is exactly its size.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_QUICKACK,
            (&raw const value).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn set_delack(_fd: RawFd) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "TCP_QUICKACK is a Linux-only socket option; the delack_srv arm cannot run on this platform",
    ))
}

/// Step 1, on the LISTENING socket before `accept`.
pub fn apply_listener(fd: RawFd) -> DelackInfo {
    let mut info = DelackInfo::default();
    match set_delack(fd) {
        Ok(()) => info.listener_set = true,
        Err(e) => info.error = Some(format!("setsockopt TCP_QUICKACK=0 on the listener: {e}")),
    }
    info
}

/// Step 2, on the ACCEPTED socket: record whether delayed-ACK mode was inherited, set it again,
/// and record the read-back.
pub fn confirm_accepted(fd: RawFd, info: &mut DelackInfo) {
    info.inherited = read_delack(fd);
    if let Err(e) = set_delack(fd) {
        if info.error.is_none() {
            info.error = Some(format!(
                "setsockopt TCP_QUICKACK=0 on the accepted socket: {e}"
            ));
        }
        return;
    }
    info.accepted_delack = read_delack(fd);
    if info.accepted_delack != Some(true) && info.error.is_none() {
        info.error = Some(format!(
            "TCP_QUICKACK read back {:?} after the set (expected delayed-ACK mode)",
            info.accepted_delack
        ));
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};
    use std::os::fd::AsRawFd;

    #[test]
    fn delack_is_set_and_read_back() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut info = apply_listener(listener.as_raw_fd());
        assert!(info.listener_set, "{info:?}");
        let addr = listener.local_addr().unwrap();
        let _client = TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();
        confirm_accepted(server.as_raw_fd(), &mut info);
        assert_eq!(info.accepted_delack, Some(true), "{info:?}");
        assert!(info.error.is_none(), "{info:?}");
        assert!(info.inherited.is_some());
    }

    #[test]
    fn a_fresh_socket_is_in_quickack_mode() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        assert_eq!(read_delack(client.as_raw_fd()), Some(false));
        assert_eq!(read_delack(-1), None);
    }
}

#[cfg(all(test, not(target_os = "linux")))]
mod tests {
    use super::*;

    #[test]
    fn unsupported_off_linux_is_an_error_not_a_silent_base() {
        let info = apply_listener(0);
        assert!(!info.listener_set);
        assert!(info.error.is_some());
    }
}
