//! `CountingStream`: a `Read + Write` wrapper that counts wire bytes and records the
//! markers the flight-size and timing metrics are built from (DESIGN.md §3.3):
//!
//! * `written_before_first_read` — bytes written when the first `read()` is issued.
//!   On the client this is exactly the ClientHello record (rustls' first flight is one
//!   record and nothing is read before it has been written).
//! * `read_before_first_write` — bytes read when the first `write()` is issued.
//!   On the server this is exactly the ClientHello it received.
//! * `first_read_at` — when the first `read()` call was *issued* (on the server ≈ accept,
//!   because rustls issues the read immediately and it then blocks until the ClientHello
//!   arrives).
//! * `first_data_read_at` — when the first `read()` that delivered ≥ 1 byte *returned*: the
//!   "first TLS byte read" anchor of the server `handshake_ns` (DESIGN §2.5 / §13.8).
//! * `first_write_at` — when the first `write()` / `write_vectored()` was issued (client:
//!   first TLS byte sent).
//!
//! Two more responsibilities live here because this is the only layer that sees every
//! socket call:
//!
//! * **Vectored writes are forwarded.** rustls writes every queued record of a flight with ONE
//!   `write_vectored` (up to 64 slices, `ChunkVecBuffer::write_to`). std's default
//!   `write_vectored` would write only the first slice through `write()`, turning each TLS
//!   record into its own syscall and — with `TCP_NODELAY` — its own TCP segment. Forwarding
//!   keeps the server flight a single `writev(2)` that the kernel cuts at the MSS, exactly as a
//!   bare `TcpStream` behaves. `write_calls` counts one per `write()`/`write_vectored()` call,
//!   i.e. one per syscall.
//! * **The trial deadline is enforced per syscall.** rustls' `complete_io` runs the whole
//!   handshake inside one call and swallows a socket timeout once some bytes moved, so a
//!   once-off `SO_RCVTIMEO` can let a stalled handshake overrun `--timeout-ms` by up to 2×.
//!   With a deadline set ([`ByteCounters::set_deadline`]) every `read`/`write` first fails with
//!   `TimedOut` if the deadline has passed and otherwise re-arms the socket timeout to the
//!   remaining budget ([`ArmTimeout`]) so no single blocking call can outlive it. Cost: one
//!   `setsockopt` per call (a handful per handshake, ~1 µs each).
//!
//! * **Record boundaries can be requested per write (`MSG_EOR`).** The `tail_guard` arm
//!   ([`crate::tail_guard`]) needs its ClientHello and each guard record to end a TCP segment that
//!   nothing later may be appended to. While [`ByteCounters::set_eor`] is on, every `write()` is
//!   one `send(2)` with `MSG_EOR` ([`ArmTimeout::send_eor`]); the number of writes that asked for
//!   it and the number the kernel accepted it on are counted, so the result can prove it. Off by
//!   default: no other arm ever sets a flag, so their syscalls are unchanged.
//!
//! The wrapper sits *below* the `Transport`, directly on the `TcpStream`, so the counts are
//! bytes on the TCP stream regardless of any future FEC layer above it.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

/// Sentinel stored in [`ByteCounters::deadline_ns`] when no deadline is set.
const NO_DEADLINE: u64 = u64::MAX;

/// Shared counters; the handshaker keeps an `Arc` clone and reads it after the handshake.
#[derive(Debug)]
pub struct ByteCounters {
    /// `t0` passed at construction; all `*_at` values are offsets from it.
    base: Instant,
    bytes_read: AtomicU64,
    bytes_written: AtomicU64,
    read_calls: AtomicU64,
    write_calls: AtomicU64,
    /// `bytes_written` at the moment of the FIRST `read()` call (set before the read happens).
    written_before_first_read: OnceLock<u64>,
    /// `bytes_read` at the moment of the FIRST `write()`/`write_vectored()` call.
    read_before_first_write: OnceLock<u64>,
    /// When the first `read()` call was issued (before it blocked).
    first_read_at: OnceLock<Instant>,
    /// When the first `read()` that returned ≥ 1 byte returned (first TLS byte read).
    first_data_read_at: OnceLock<Instant>,
    /// When the first `write()`/`write_vectored()` call was made (client: first TLS byte sent).
    first_write_at: OnceLock<Instant>,
    /// Trial deadline as a ns offset from `base`; [`NO_DEADLINE`] when unset.
    deadline_ns: AtomicU64,
    /// While true, `write()` asks for `MSG_EOR` (see the module docs).
    eor: AtomicBool,
    /// `write()` calls issued while [`Self::eor`] was on.
    eor_requested_writes: AtomicU64,
    /// ... of which the kernel accepted `MSG_EOR` on (`send(2)` returned success).
    eor_writes: AtomicU64,
}

/// A point-in-time copy of [`ByteCounters`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub struct CounterSnapshot {
    pub bytes_read: u64,
    pub bytes_written: u64,
    pub read_calls: u64,
    pub write_calls: u64,
    pub written_before_first_read: Option<u64>,
    pub read_before_first_write: Option<u64>,
    /// Offset of the first `read()` call (issue time) from `base`, in ns.
    pub first_read_ns: Option<u64>,
    /// Offset of the return of the first non-empty `read()` from `base`, in ns.
    pub first_data_read_ns: Option<u64>,
    /// Offset of the first `write()`/`write_vectored()` from `base`, in ns.
    pub first_write_ns: Option<u64>,
}

impl ByteCounters {
    /// Counters anchored at `base` (the process `t0`), with no deadline.
    pub fn new(base: Instant) -> Self {
        Self {
            base,
            bytes_read: AtomicU64::new(0),
            bytes_written: AtomicU64::new(0),
            read_calls: AtomicU64::new(0),
            write_calls: AtomicU64::new(0),
            written_before_first_read: OnceLock::new(),
            read_before_first_write: OnceLock::new(),
            first_read_at: OnceLock::new(),
            first_data_read_at: OnceLock::new(),
            first_write_at: OnceLock::new(),
            deadline_ns: AtomicU64::new(NO_DEADLINE),
            eor: AtomicBool::new(false),
            eor_requested_writes: AtomicU64::new(0),
            eor_writes: AtomicU64::new(0),
        }
    }

    /// Ask for (`true`) or stop asking for (`false`) `MSG_EOR` on every subsequent `write()`.
    pub fn set_eor(&self, on: bool) {
        self.eor.store(on, Ordering::SeqCst);
    }

    /// `(writes that asked for MSG_EOR, writes the kernel accepted it on)`.
    pub fn eor_counts(&self) -> (u64, u64) {
        (
            self.eor_requested_writes.load(Ordering::SeqCst),
            self.eor_writes.load(Ordering::SeqCst),
        )
    }

    /// `Instant` of the first `write()`/`write_vectored()` call, if any.
    pub fn first_write_at(&self) -> Option<Instant> {
        self.first_write_at.get().copied()
    }

    /// `Instant` at which the first `read()` call was issued, if any (the JSON
    /// `timestamps.first_read_ns` comes from the snapshot; this accessor is for callers that
    /// need the `Instant` itself).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn first_read_at(&self) -> Option<Instant> {
        self.first_read_at.get().copied()
    }

    /// `Instant` at which the first `read()` that delivered ≥ 1 byte returned, if any.
    /// This is the "first TLS byte read" anchor of the server `handshake_ns`.
    pub fn first_data_read_at(&self) -> Option<Instant> {
        self.first_data_read_at.get().copied()
    }

    /// Enforce `deadline` on every subsequent `read`/`write`: a call issued at or after it
    /// fails with `io::ErrorKind::TimedOut` without touching the socket, and a call issued
    /// before it re-arms the socket timeout to the remaining time. May be called again to
    /// tighten or extend the deadline (e.g. for the bounded close phase).
    pub fn set_deadline(&self, deadline: Instant) {
        let off = u64::try_from(deadline.saturating_duration_since(self.base).as_nanos())
            .unwrap_or(NO_DEADLINE - 1)
            .min(NO_DEADLINE - 1);
        self.deadline_ns.store(off, Ordering::SeqCst);
    }

    /// Remove the deadline; calls block only as long as the socket's own timeouts allow.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn clear_deadline(&self) {
        self.deadline_ns.store(NO_DEADLINE, Ordering::SeqCst);
    }

    /// The current deadline, if any.
    pub fn deadline(&self) -> Option<Instant> {
        match self.deadline_ns.load(Ordering::SeqCst) {
            NO_DEADLINE => None,
            off => self.base.checked_add(Duration::from_nanos(off)),
        }
    }

    /// `Ok(None)` when no deadline is set, `Ok(Some(remaining))` while it lies ahead, and
    /// `Err(TimedOut)` once it has passed.
    pub fn remaining_before_deadline(&self) -> io::Result<Option<Duration>> {
        let Some(deadline) = self.deadline() else {
            return Ok(None);
        };
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "trial deadline passed before the socket call was issued",
            ));
        }
        Ok(Some(rem))
    }

    /// Copy every counter.
    pub fn snapshot(&self) -> CounterSnapshot {
        let off = |i: &OnceLock<Instant>| {
            i.get()
                .map(|t| u64::try_from(t.duration_since(self.base).as_nanos()).unwrap_or(u64::MAX))
        };
        CounterSnapshot {
            bytes_read: self.bytes_read.load(Ordering::SeqCst),
            bytes_written: self.bytes_written.load(Ordering::SeqCst),
            read_calls: self.read_calls.load(Ordering::SeqCst),
            write_calls: self.write_calls.load(Ordering::SeqCst),
            written_before_first_read: self.written_before_first_read.get().copied(),
            read_before_first_write: self.read_before_first_write.get().copied(),
            first_read_ns: off(&self.first_read_at),
            first_data_read_ns: off(&self.first_data_read_at),
            first_write_ns: off(&self.first_write_at),
        }
    }

    fn before_read(&self) {
        let _ = self.first_read_at.set(Instant::now());
        let _ = self
            .written_before_first_read
            .set(self.bytes_written.load(Ordering::SeqCst));
        self.read_calls.fetch_add(1, Ordering::SeqCst);
    }

    fn after_read(&self, n: usize) {
        if n > 0 {
            let _ = self.first_data_read_at.set(Instant::now());
        }
        self.bytes_read.fetch_add(n as u64, Ordering::SeqCst);
    }

    fn before_write(&self) {
        let _ = self.first_write_at.set(Instant::now());
        let _ = self
            .read_before_first_write
            .set(self.bytes_read.load(Ordering::SeqCst));
        self.write_calls.fetch_add(1, Ordering::SeqCst);
    }

    fn after_write(&self, n: usize) {
        self.bytes_written.fetch_add(n as u64, Ordering::SeqCst);
    }
}

/// Re-arming of the socket-level timeouts used by the deadline enforcement. Implemented for
/// `TcpStream` (`SO_RCVTIMEO` / `SO_SNDTIMEO`); in-memory test doubles use the no-op defaults.
pub trait ArmTimeout {
    /// Bound the next blocking read to `remaining` (never zero).
    fn arm_read_timeout(&self, remaining: Duration) -> io::Result<()> {
        let _ = remaining;
        Ok(())
    }

    /// Bound the next blocking write to `remaining` (never zero).
    fn arm_write_timeout(&self, remaining: Duration) -> io::Result<()> {
        let _ = remaining;
        Ok(())
    }

    /// Write `buf` as ONE `send(2)` carrying `MSG_EOR`, so the kernel marks the last buffer it
    /// fills as end-of-record and never appends later data to it (Linux `tcp_sendmsg_locked` sets
    /// `TCP_SKB_CB(skb)->eor`; `tcp_skb_can_collapse_to()` then refuses to grow that skb, which
    /// also exempts it from autocorking and from collapsing on retransmission). `None` = this
    /// stream / platform cannot do it, and the caller falls back to a plain write.
    fn send_eor(&self, buf: &[u8]) -> Option<io::Result<usize>> {
        let _ = buf;
        None
    }
}

impl ArmTimeout for TcpStream {
    fn arm_read_timeout(&self, remaining: Duration) -> io::Result<()> {
        self.set_read_timeout(Some(remaining))
    }

    fn arm_write_timeout(&self, remaining: Duration) -> io::Result<()> {
        self.set_write_timeout(Some(remaining))
    }

    /// Linux only: the end-of-record semantics are Linux's (`MSG_EOR` on a TCP socket). Every
    /// other platform reports `None`; the tail guard records that and a Mac row is never a
    /// dataset row anyway (DESIGN.md §13.32).
    #[cfg(target_os = "linux")]
    fn send_eor(&self, buf: &[u8]) -> Option<io::Result<usize>> {
        use std::os::fd::AsRawFd;
        // SAFETY: `buf` is a valid, initialised slice of `buf.len()` bytes for the duration of
        // the call; the fd is owned by `self`. MSG_NOSIGNAL is what std's own write() passes.
        let rc = unsafe {
            libc::send(
                self.as_raw_fd(),
                buf.as_ptr().cast::<libc::c_void>(),
                buf.len(),
                libc::MSG_EOR | libc::MSG_NOSIGNAL,
            )
        };
        Some(if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(rc as usize)
        })
    }
}

/// A `Read + Write` wrapper that updates a shared [`ByteCounters`].
#[derive(Debug)]
pub struct CountingStream<S> {
    inner: S,
    counters: Arc<ByteCounters>,
}

impl<S> CountingStream<S> {
    /// Wrap `inner`; offsets are relative to `base`.
    pub fn new(inner: S, base: Instant) -> Self {
        Self {
            inner,
            counters: Arc::new(ByteCounters::new(base)),
        }
    }

    /// Shared handle to the counters (survives boxing the stream).
    pub fn counters(&self) -> Arc<ByteCounters> {
        Arc::clone(&self.counters)
    }

    /// Convenience: `self.counters().snapshot()`.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn snapshot(&self) -> CounterSnapshot {
        self.counters.snapshot()
    }

    /// The wrapped stream.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    /// Unwrap.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: Read + ArmTimeout> Read for CountingStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.counters.before_read();
        if let Some(rem) = self.counters.remaining_before_deadline()? {
            self.inner.arm_read_timeout(rem)?;
        }
        let n = self.inner.read(buf)?;
        self.counters.after_read(n);
        Ok(n)
    }
}

impl<S: Write + ArmTimeout> Write for CountingStream<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.counters.before_write();
        if let Some(rem) = self.counters.remaining_before_deadline()? {
            self.inner.arm_write_timeout(rem)?;
        }
        let n = if self.counters.eor.load(Ordering::SeqCst) {
            self.counters
                .eor_requested_writes
                .fetch_add(1, Ordering::SeqCst);
            match self.inner.send_eor(buf) {
                Some(r) => {
                    let n = r?;
                    self.counters.eor_writes.fetch_add(1, Ordering::SeqCst);
                    n
                }
                None => self.inner.write(buf)?,
            }
        } else {
            self.inner.write(buf)?
        };
        self.counters.after_write(n);
        Ok(n)
    }

    /// Forward vectored writes (see the module docs): one `writev(2)` per flight, counted as
    /// one `write_calls`. `is_write_vectored` is deliberately NOT overridden (unstable API;
    /// rustls calls `write_vectored` unconditionally).
    fn write_vectored(&mut self, bufs: &[io::IoSlice<'_>]) -> io::Result<usize> {
        if self.counters.eor.load(Ordering::SeqCst) {
            // MSG_EOR is a per-send(2) property: flatten into the single-buffer path.
            let flat: Vec<u8> = bufs.iter().flat_map(|b| b.iter().copied()).collect();
            return self.write(&flat);
        }
        self.counters.before_write();
        if let Some(rem) = self.counters.remaining_before_deadline()? {
            self.inner.arm_write_timeout(rem)?;
        }
        let n = self.inner.write_vectored(bufs)?;
        self.counters.after_write(n);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::io::{Cursor, IoSlice};

    /// A duplex in-memory stream: reads come from `input`, writes go to `output`.
    struct Duplex {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
    }
    impl Read for Duplex {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.input.read(buf)
        }
    }
    impl Write for Duplex {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.output.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl ArmTimeout for Duplex {}

    #[test]
    fn markers_client_pattern_write_then_read() {
        let d = Duplex {
            input: Cursor::new(vec![9u8; 100]),
            output: Vec::new(),
        };
        let base = Instant::now();
        let mut cs = CountingStream::new(d, base);
        let snap = cs.snapshot();
        assert_eq!(snap.written_before_first_read, None);
        assert_eq!(snap.first_write_ns, None);
        assert_eq!(snap.first_data_read_ns, None);

        cs.write_all(&[1u8; 230]).unwrap(); // "ClientHello"
        cs.write_all(&[2u8; 10]).unwrap();
        let mut buf = [0u8; 64];
        assert_eq!(cs.read(&mut buf).unwrap(), 64);
        assert_eq!(cs.read(&mut buf).unwrap(), 36);
        assert_eq!(cs.read(&mut buf).unwrap(), 0);
        cs.write_all(&[3u8; 6]).unwrap();

        let snap = cs.snapshot();
        assert_eq!(snap.bytes_written, 246);
        assert_eq!(snap.bytes_read, 100);
        assert_eq!(snap.write_calls, 3);
        assert_eq!(snap.read_calls, 3);
        assert_eq!(snap.written_before_first_read, Some(240));
        assert_eq!(snap.read_before_first_write, Some(0));
        assert!(snap.first_write_ns.is_some());
        assert!(snap.first_read_ns.is_some());
        assert!(snap.first_data_read_ns.is_some());
        assert!(snap.first_write_ns <= snap.first_read_ns);
        assert!(snap.first_read_ns <= snap.first_data_read_ns);
        assert_eq!(cs.get_ref().output.len(), 246);
    }

    #[test]
    fn markers_server_pattern_read_then_write() {
        let d = Duplex {
            input: Cursor::new(vec![7u8; 300]),
            output: Vec::new(),
        };
        let mut cs = CountingStream::new(d, Instant::now());
        let mut buf = [0u8; 256];
        assert_eq!(cs.read(&mut buf).unwrap(), 256);
        assert_eq!(cs.read(&mut buf).unwrap(), 44);
        cs.write_all(&[0u8; 1200]).unwrap();
        let snap = cs.snapshot();
        assert_eq!(snap.read_before_first_write, Some(300));
        assert_eq!(snap.written_before_first_read, Some(0));
        assert_eq!(snap.bytes_written, 1200);
        let counters = cs.counters();
        assert_eq!(counters.snapshot(), snap);
        assert!(counters.first_data_read_at().unwrap() >= counters.first_read_at().unwrap());
        let inner = cs.into_inner();
        assert_eq!(inner.output.len(), 1200);
    }

    /// Fails every call; `write_vectored` fails with a distinct kind so the test can tell the
    /// forwarded path from std's default (which would go through `write`).
    struct Failing;
    impl Read for Failing {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::WouldBlock, "wb"))
        }
    }
    impl Write for Failing {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::TimedOut, "to"))
        }
        fn write_vectored(&mut self, _: &[IoSlice<'_>]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "bp"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl ArmTimeout for Failing {}

    #[test]
    fn errors_propagate_and_are_not_counted_as_bytes() {
        let mut cs = CountingStream::new(Failing, Instant::now());
        let mut b = [0u8; 4];
        assert_eq!(
            cs.read(&mut b).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(cs.write(&b).unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            cs.write_vectored(&[IoSlice::new(&b), IoSlice::new(&b)])
                .unwrap_err()
                .kind(),
            io::ErrorKind::BrokenPipe
        );
        let snap = cs.snapshot();
        assert_eq!(snap.bytes_read, 0);
        assert_eq!(snap.bytes_written, 0);
        assert_eq!(snap.read_calls, 1);
        assert_eq!(snap.write_calls, 2);
        assert_eq!(snap.first_data_read_ns, None, "a failed read is not data");
    }

    /// Records every `write_vectored` (iovec count) and gathers all bytes, like a socket does.
    #[derive(Default)]
    struct Gather {
        out: Vec<u8>,
        plain_writes: usize,
        vectored_iovecs: Vec<usize>,
    }
    impl Write for Gather {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.plain_writes += 1;
            self.out.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
            self.vectored_iovecs.push(bufs.len());
            let mut n = 0;
            for b in bufs {
                self.out.extend_from_slice(b);
                n += b.len();
            }
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl ArmTimeout for Gather {}

    /// The rustls server flight shape: ServerHello, CCS, one encrypted record, written with a
    /// single `write_vectored` — must reach the inner stream as ONE vectored call.
    #[test]
    fn write_vectored_is_forwarded_as_one_call() {
        let mut cs = CountingStream::new(Gather::default(), Instant::now());
        let sh = [1u8; 128];
        let ccs = [2u8; 6];
        let enc = [3u8; 1200];
        let bufs = [IoSlice::new(&sh), IoSlice::new(&ccs), IoSlice::new(&enc)];
        assert_eq!(cs.write_vectored(&bufs).unwrap(), 1334);
        let snap = cs.snapshot();
        assert_eq!(snap.write_calls, 1, "one syscall for the whole flight");
        assert_eq!(snap.bytes_written, 1334);
        assert_eq!(snap.read_before_first_write, Some(0));
        assert_eq!(snap.written_before_first_read, None);
        assert!(snap.first_write_ns.is_some());
        let g = cs.get_ref();
        assert_eq!(g.vectored_iovecs, vec![3]);
        assert_eq!(g.plain_writes, 0);
        assert_eq!(g.out.len(), 1334);
        assert_eq!(&g.out[..128], &sh[..]);
        assert_eq!(&g.out[128..134], &ccs[..]);
        assert_eq!(&g.out[134..], &enc[..]);
    }

    /// Reader whose first call fails, second returns EOF, third sleeps then returns data:
    /// only the third sets `first_data_read_at`.
    struct Staged(u8);
    impl Read for Staged {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0 += 1;
            match self.0 {
                1 => Err(io::Error::new(io::ErrorKind::WouldBlock, "wb")),
                2 => Ok(0),
                _ => {
                    std::thread::sleep(Duration::from_millis(50));
                    buf[..10].fill(7);
                    Ok(10)
                }
            }
        }
    }
    impl ArmTimeout for Staged {}

    #[test]
    fn first_data_read_marks_the_return_of_the_first_non_empty_read() {
        let mut cs = CountingStream::new(Staged(0), Instant::now());
        let mut buf = [0u8; 64];
        assert!(cs.read(&mut buf).is_err());
        assert!(cs.counters().first_read_at().is_some());
        assert_eq!(cs.counters().first_data_read_at(), None, "Err is not data");
        assert_eq!(cs.read(&mut buf).unwrap(), 0);
        assert_eq!(cs.counters().first_data_read_at(), None, "EOF is not data");
        assert_eq!(cs.read(&mut buf).unwrap(), 10);
        let c = cs.counters();
        let issued = c.first_read_at().unwrap();
        let data = c.first_data_read_at().unwrap();
        assert!(
            data.duration_since(issued) >= Duration::from_millis(50),
            "first_data_read_at must be stamped after the blocking read returned"
        );
        let snap = c.snapshot();
        assert!(snap.first_data_read_ns.unwrap() >= snap.first_read_ns.unwrap() + 50_000_000);
        assert_eq!(snap.bytes_read, 10);
        assert_eq!(snap.read_calls, 3);
    }

    /// Records the timeouts armed on it and how often it was actually called.
    #[derive(Default)]
    struct Armed {
        read_arms: RefCell<Vec<Duration>>,
        write_arms: RefCell<Vec<Duration>>,
        reads: usize,
        writes: usize,
    }
    impl Read for Armed {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.reads += 1;
            buf[0] = 1;
            Ok(1)
        }
    }
    impl Write for Armed {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.writes += 1;
            Ok(buf.len())
        }
        fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
            self.writes += 1;
            Ok(bufs.iter().map(|b| b.len()).sum())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl ArmTimeout for Armed {
        fn arm_read_timeout(&self, remaining: Duration) -> io::Result<()> {
            self.read_arms.borrow_mut().push(remaining);
            Ok(())
        }
        fn arm_write_timeout(&self, remaining: Duration) -> io::Result<()> {
            self.write_arms.borrow_mut().push(remaining);
            Ok(())
        }
    }

    #[test]
    fn deadline_is_enforced_per_call_and_rearms_the_socket_timeout() {
        let base = Instant::now();
        let mut cs = CountingStream::new(Armed::default(), base);
        let mut buf = [0u8; 8];
        // No deadline: nothing is armed.
        assert_eq!(cs.read(&mut buf).unwrap(), 1);
        assert!(cs.get_ref().read_arms.borrow().is_empty());
        assert_eq!(cs.counters().deadline(), None);

        // A live deadline: every call re-arms with the remaining time (0 < rem <= budget).
        let c = cs.counters();
        c.set_deadline(Instant::now() + Duration::from_millis(100));
        assert!(c.deadline().is_some());
        assert_eq!(cs.read(&mut buf).unwrap(), 1);
        assert_eq!(cs.write(&buf[..4]).unwrap(), 4);
        assert_eq!(
            cs.write_vectored(&[IoSlice::new(&buf[..2]), IoSlice::new(&buf[..3])])
                .unwrap(),
            5
        );
        {
            let g = cs.get_ref();
            let r = g.read_arms.borrow();
            let w = g.write_arms.borrow();
            assert_eq!(r.len(), 1);
            assert_eq!(w.len(), 2);
            for d in r.iter().chain(w.iter()) {
                assert!(!d.is_zero() && *d <= Duration::from_millis(100), "{d:?}");
            }
        }

        // An expired deadline: TimedOut before the socket is touched; the call is still counted.
        c.set_deadline(base);
        let before = cs.snapshot();
        assert_eq!(
            cs.read(&mut buf).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(cs.write(&buf).unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            cs.write_vectored(&[IoSlice::new(&buf)]).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        let after = cs.snapshot();
        assert_eq!(after.read_calls, before.read_calls + 1);
        assert_eq!(after.write_calls, before.write_calls + 2);
        assert_eq!(after.bytes_read, before.bytes_read);
        assert_eq!(after.bytes_written, before.bytes_written);
        assert_eq!(cs.get_ref().reads, 2, "the socket was not called");
        assert_eq!(cs.get_ref().writes, 2, "the socket was not called");
        assert_eq!(cs.get_ref().read_arms.borrow().len(), 1, "nothing armed");

        // Cleared: back to plain forwarding.
        c.clear_deadline();
        assert_eq!(c.deadline(), None);
        assert_eq!(cs.read(&mut buf).unwrap(), 1);
        assert_eq!(cs.get_ref().read_arms.borrow().len(), 1);
    }

    #[test]
    fn tcp_stream_arm_timeout_sets_socket_timeouts() {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let s = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        s.arm_read_timeout(Duration::from_millis(250)).unwrap();
        s.arm_write_timeout(Duration::from_millis(750)).unwrap();
        // The kernel rounds SO_RCVTIMEO/SO_SNDTIMEO up to its tick (observed 252 ms on WSL2).
        let rt = s.read_timeout().unwrap().unwrap();
        let wt = s.write_timeout().unwrap().unwrap();
        assert!(
            (Duration::from_millis(250)..Duration::from_millis(270)).contains(&rt),
            "{rt:?}"
        );
        assert!(
            (Duration::from_millis(750)..Duration::from_millis(770)).contains(&wt),
            "{wt:?}"
        );
        // The deadline path must produce a real socket timeout: read on an idle socket.
        let mut cs = CountingStream::new(s, Instant::now());
        cs.counters()
            .set_deadline(Instant::now() + Duration::from_millis(60));
        let t = Instant::now();
        let mut b = [0u8; 4];
        let e = cs.read(&mut b).unwrap_err();
        assert!(
            matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ),
            "{e:?}"
        );
        assert!(t.elapsed() >= Duration::from_millis(50));
        assert!(t.elapsed() < Duration::from_millis(500));
        assert_eq!(cs.read(&mut b).unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    /// Full classical handshake over 127.0.0.1 through two CountingStreams (in-process,
    /// two threads). Asserts the byte identities the flight metrics rely on and the syscall
    /// shape after `write_vectored` forwarding (server flight = ONE write).
    #[test]
    fn loopback_classical_handshake_byte_identities() {
        use crate::certs::generate_chain;
        use crate::config::{CertProfile, KeyExchangeConfig};
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
        use std::net::{TcpListener, TcpStream};

        let chain = generate_chain(CertProfile::EcdsaP256, 1).unwrap();
        let certs: Vec<CertificateDer<'static>> = chain
            .chain_pem
            .iter()
            .map(|p| CertificateDer::from_pem_slice(p.as_bytes()).unwrap())
            .collect();
        let key = PrivateKeyDer::from_pem_slice(chain.leaf_key_pem.as_bytes()).unwrap();
        let root = CertificateDer::from_pem_slice(chain.root_pem.as_bytes()).unwrap();

        let kex = KeyExchangeConfig::Classical;
        let mut sc = rustls::ServerConfig::builder_with_provider(kex.crypto_provider().unwrap())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        sc.send_tls13_tickets = 0;
        let sc = Arc::new(sc);
        let mut roots = rustls::RootCertStore::empty();
        roots.add(root).unwrap();
        let mut cc = rustls::ClientConfig::builder_with_provider(kex.crypto_provider().unwrap())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cc.resumption = rustls::client::Resumption::disabled();
        let cc = Arc::new(cc);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let base = Instant::now();
        let server = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            tcp.set_nodelay(true).unwrap();
            let mut cs = CountingStream::new(tcp, base);
            cs.counters()
                .set_deadline(Instant::now() + Duration::from_secs(10));
            let mut conn = rustls::ServerConnection::new(sc).unwrap();
            while conn.is_handshaking() {
                conn.complete_io(&mut cs).unwrap();
            }
            let snap = cs.snapshot();
            let kind = conn.handshake_kind();
            let coalesced = crate::handshake::coalesced_close_notify_bytes(&mut conn);
            // drain the client's close_notify, then close.
            crate::handshake::drain_until_closed(
                &mut conn,
                &mut cs,
                Instant::now() + Duration::from_secs(2),
            );
            conn.send_close_notify();
            while conn.wants_write() {
                conn.write_tls(&mut cs).unwrap();
            }
            (snap, kind, coalesced)
        });

        let mut conn = rustls::ClientConnection::new(
            cc,
            ServerName::try_from("pqbench.local".to_string()).unwrap(),
        )
        .unwrap();
        /// Keeps a copy of the bytes passed to the FIRST write so the test can parse the TLS
        /// record header the client actually put on the wire. Forwards `write_vectored` and
        /// the timeout arming so it mirrors a bare `TcpStream`.
        struct FirstWriteRecorder {
            inner: TcpStream,
            first: Option<Vec<u8>>,
        }
        impl Read for FirstWriteRecorder {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.inner.read(buf)
            }
        }
        impl Write for FirstWriteRecorder {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                let n = self.inner.write(buf)?;
                if self.first.is_none() {
                    self.first = Some(buf[..n].to_vec());
                }
                Ok(n)
            }
            fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
                let n = self.inner.write_vectored(bufs)?;
                if self.first.is_none() {
                    let all: Vec<u8> = bufs.iter().flat_map(|b| b.iter().copied()).collect();
                    self.first = Some(all[..n].to_vec());
                }
                Ok(n)
            }
            fn flush(&mut self) -> io::Result<()> {
                self.inner.flush()
            }
        }
        impl ArmTimeout for FirstWriteRecorder {
            fn arm_read_timeout(&self, remaining: Duration) -> io::Result<()> {
                self.inner.arm_read_timeout(remaining)
            }
            fn arm_write_timeout(&self, remaining: Duration) -> io::Result<()> {
                self.inner.arm_write_timeout(remaining)
            }
        }

        let tcp = TcpStream::connect(addr).unwrap();
        tcp.set_nodelay(true).unwrap();
        let mut cs = CountingStream::new(
            FirstWriteRecorder {
                inner: tcp,
                first: None,
            },
            base,
        );
        cs.counters()
            .set_deadline(Instant::now() + Duration::from_secs(10));
        while conn.is_handshaking() {
            conn.complete_io(&mut cs).unwrap();
        }
        let client_snap = cs.snapshot();
        let first_write = cs.get_ref().first.clone().expect("client wrote something");
        assert_eq!(conn.handshake_kind(), Some(rustls::HandshakeKind::Full));
        conn.send_close_notify();
        while conn.wants_write() {
            conn.write_tls(&mut cs).unwrap();
        }
        let (server_snap, server_kind, coalesced) = server.join().unwrap();
        assert!(coalesced == 0 || coalesced == 24, "coalesced {coalesced}");
        assert_eq!(server_kind, Some(rustls::HandshakeKind::Full));

        // client_hello_bytes: identical on both sides and equal to the record length + 5.
        let ch_client = client_snap.written_before_first_read.unwrap();
        let ch_server = server_snap.read_before_first_write.unwrap();
        assert_eq!(
            ch_client, ch_server,
            "client {client_snap:?} server {server_snap:?}"
        );
        assert!(
            ch_client > 100 && ch_client < 400,
            "client hello {ch_client}"
        );
        // The first write is exactly one TLS record: handshake content type (0x16), legacy
        // record version 0x0301, then the big-endian body length. client_hello_bytes must equal
        // that declared length + the 5-byte header.
        assert_eq!(first_write[0], 0x16, "not a handshake record");
        assert_eq!(&first_write[1..3], &[0x03, 0x01], "legacy record version");
        let declared = u64::from(u16::from_be_bytes([first_write[3], first_write[4]]));
        assert_eq!(
            ch_client,
            declared + 5,
            "client_hello_bytes != record length + 5"
        );
        assert_eq!(first_write.len() as u64, ch_client);
        assert_eq!(
            client_snap.bytes_written,
            server_snap.bytes_read - coalesced
        );
        assert_eq!(client_snap.bytes_read, server_snap.bytes_written);
        assert!(
            client_snap.bytes_read > 500,
            "server flight {}",
            client_snap.bytes_read
        );
        assert!(client_snap.first_write_ns.unwrap() <= client_snap.first_read_ns.unwrap());
        assert!(server_snap.first_read_ns.unwrap() <= server_snap.first_write_ns.unwrap());
        assert!(server_snap.first_read_ns.unwrap() <= server_snap.first_data_read_ns.unwrap());
        assert!(server_snap.first_data_read_ns.unwrap() <= server_snap.first_write_ns.unwrap());
        // Syscall shape: the server flight (ServerHello + CCS + encrypted records) is queued by
        // one process_new_packets and leaves in ONE writev; the client writes the ClientHello,
        // then CCS + Finished together (or CCS alone if the server flight spanned two reads).
        assert_eq!(
            server_snap.write_calls, 1,
            "server flight must be one write_vectored: {server_snap:?}"
        );
        assert!(
            (2..=3).contains(&client_snap.write_calls),
            "client write_calls {}",
            client_snap.write_calls
        );
    }

    /// `MSG_EOR` is requested only while `set_eor(true)`, routed through `send_eor`, and counted;
    /// a stream that cannot do it falls back to a plain write and the counts say so.
    #[test]
    fn eor_writes_are_routed_and_counted() {
        struct EorSink {
            plain: Vec<Vec<u8>>,
            eor: RefCell<Vec<Vec<u8>>>,
            supports_eor: bool,
        }
        impl Write for EorSink {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.plain.push(buf.to_vec());
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        impl ArmTimeout for EorSink {
            fn send_eor(&self, buf: &[u8]) -> Option<io::Result<usize>> {
                if !self.supports_eor {
                    return None;
                }
                self.eor.borrow_mut().push(buf.to_vec());
                Some(Ok(buf.len()))
            }
        }
        for supports_eor in [true, false] {
            let sink = EorSink {
                plain: Vec::new(),
                eor: RefCell::new(Vec::new()),
                supports_eor,
            };
            let mut cs = CountingStream::new(sink, Instant::now());
            let counters = cs.counters();
            cs.write_all(b"before").unwrap();
            counters.set_eor(true);
            cs.write_all(b"hello").unwrap();
            let n = cs
                .write_vectored(&[IoSlice::new(b"ab"), IoSlice::new(b"cd")])
                .unwrap();
            assert_eq!(n, 4);
            counters.set_eor(false);
            cs.write_all(b"after").unwrap();
            let snap = counters.snapshot();
            assert_eq!(snap.bytes_written, 6 + 5 + 4 + 5);
            assert_eq!(snap.write_calls, 4);
            let sink = cs.into_inner();
            if supports_eor {
                assert_eq!(counters.eor_counts(), (2, 2));
                assert_eq!(
                    *sink.eor.borrow(),
                    vec![b"hello".to_vec(), b"abcd".to_vec()]
                );
                assert_eq!(sink.plain, vec![b"before".to_vec(), b"after".to_vec()]);
            } else {
                assert_eq!(counters.eor_counts(), (2, 0), "asked twice, never applied");
                assert!(sink.eor.borrow().is_empty());
                assert_eq!(sink.plain.len(), 4);
            }
        }
    }
}
