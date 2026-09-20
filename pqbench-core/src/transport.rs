//! `Transport`: the extension point for the later FEC layer (DESIGN.md §3.2).
//!
//! Layering (fixed, both roles):
//!
//! ```text
//!     rustls Connection  <->  Box<dyn ReadWrite> returned by Transport::wrap
//!                        <->  CountingStream<TcpStream>   (wire-level byte counters)
//!                        <->  TcpStream
//! ```
//!
//! The `CountingStream` sits *below* the transport so `bytes_*` always mean "bytes on the
//! TCP stream", i.e. on the wire. [`TcpTransport::wrap`] is the identity (returns the
//! `CountingStream` boxed). A future `FecTransport` will implement this trait by wrapping the
//! same `CountingStream` in an encoder/decoder: TLS records go in unchanged, wire bytes grow by
//! the FEC overhead, and the wire counters below it measure exactly that overhead. No changes
//! to the handshakers, the CLI or the JSON schema are needed (only `transport` changes value).

use std::io::{Read, Write};
use std::net::TcpStream;

use crate::counting::CountingStream;
use crate::error::PqbenchError;

/// Object-safe `Read + Write`. Blanket impl so any `Read + Write` type qualifies.
pub trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

/// Wraps the counted TCP stream into whatever the TLS connection should talk to.
pub trait Transport: Send + Sync {
    /// Stable identifier written to `TrialResult.transport` (`"tcp"` for [`TcpTransport`]).
    fn name(&self) -> &'static str;
    /// Wrap the counted TCP stream. Must not perform network I/O.
    fn wrap(&self, stream: CountingStream<TcpStream>) -> Result<Box<dyn ReadWrite>, PqbenchError>;
}

/// Plain TCP: the identity transport.
#[derive(Debug, Default, Clone, Copy)]
pub struct TcpTransport;

impl Transport for TcpTransport {
    fn name(&self) -> &'static str {
        "tcp"
    }

    fn wrap(&self, stream: CountingStream<TcpStream>) -> Result<Box<dyn ReadWrite>, PqbenchError> {
        Ok(Box::new(stream))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::time::Instant;

    #[test]
    fn tcp_transport_is_identity_and_counts_wire_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let peer = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 5];
            s.read_exact(&mut buf).unwrap();
            s.write_all(b"pong!!").unwrap();
        });
        let tcp = TcpStream::connect(addr).unwrap();
        let cs = CountingStream::new(tcp, Instant::now());
        let counters = cs.counters();
        let t = TcpTransport;
        assert_eq!(t.name(), "tcp");
        let mut io = t.wrap(cs).unwrap();
        io.write_all(b"ping!").unwrap();
        let mut buf = [0u8; 6];
        io.read_exact(&mut buf).unwrap();
        peer.join().unwrap();
        let snap = counters.snapshot();
        assert_eq!(snap.bytes_written, 5);
        assert_eq!(snap.bytes_read, 6);
        assert_eq!(snap.written_before_first_read, Some(5));
    }
}
