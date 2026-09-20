//! The single error type of `pqbench-core` and its mapping to `error.kind` strings
//! and process exit codes (DESIGN.md §2.6 / §3.7).

use std::time::Duration;

use crate::result::ErrorInfo;

/// Every failure the library can produce. `main.rs` converts it to a JSON
/// `TrialResult` (`success=false`, `error={kind,message}`) and an exit code.
#[derive(Debug, thiserror::Error)]
pub enum PqbenchError {
    /// Bad arguments or an inconsistent configuration (exit 2).
    #[error("configuration: {0}")]
    Config(String),
    /// A requested key-exchange config maps to a group this provider does not offer (exit 2).
    #[error("kx group {group} for config {config} is not offered by this provider")]
    GroupUnavailable {
        config: &'static str,
        group: &'static str,
    },
    /// Socket / file I/O failure (exit 1).
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    /// A handshake-time TLS failure (alert, bad certificate, ...) (exit 1). rustls errors raised
    /// while *building* the configuration (before READY / before connecting) are configuration
    /// errors and go through [`PqbenchError::config_tls`] instead (exit 2).
    #[error("tls: {0}")]
    Tls(#[from] rustls::Error),
    /// Unreadable or malformed PEM input (exit 2).
    #[error("pem: {0}")]
    Pem(#[from] rustls::pki_types::pem::Error),
    /// `--sni` is not a valid DNS name (exit 2).
    #[error("invalid server name: {0}")]
    ServerName(#[from] rustls::pki_types::InvalidDnsNameError),
    /// rcgen failed while generating certificates (exit 1).
    #[error("certificate generation: {0}")]
    CertGen(#[from] rcgen::Error),
    /// The accept wait, connect, read or write exceeded the trial budget (exit 3).
    #[error("timeout after {0:?}")]
    Timeout(Duration),
    /// The handshake was not a plain `Full` handshake (exit 1).
    #[error("handshake used HelloRetryRequest (kind {kind}); measurement invalid")]
    HelloRetryRequest { kind: String },
    /// The negotiated group differs from the configured one (exit 1).
    #[error("negotiated group {got} (0x{codepoint:04x}) != expected {expected}")]
    KexMismatch {
        expected: &'static str,
        got: String,
        codepoint: u16,
    },
    /// The peer misbehaved at the protocol level (exit 1).
    #[error("protocol: {0}")]
    Protocol(String),
    /// JSON serialisation failed (exit 1).
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
}

/// Exit code for an `error.kind` string: `timeout` → 3, `config` → 2, anything else → 1.
pub fn exit_code_for_kind(kind: &str) -> i32 {
    match kind {
        "timeout" => 3,
        "config" => 2,
        _ => 1,
    }
}

impl PqbenchError {
    /// The `error.kind` string of DESIGN.md §2.6.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Config(_)
            | Self::GroupUnavailable { .. }
            | Self::Pem(_)
            | Self::ServerName(_) => "config",
            Self::Io(_) => "io",
            Self::Tls(_) => "tls",
            Self::CertGen(_) => "certgen",
            Self::Timeout(_) => "timeout",
            Self::HelloRetryRequest { .. } => "hello_retry_request",
            Self::KexMismatch { .. } => "kex_mismatch",
            Self::Protocol(_) | Self::Json(_) => "protocol",
        }
    }

    /// Process exit code: configuration errors 2, timeouts 3, everything else 1.
    pub fn exit_code(&self) -> i32 {
        exit_code_for_kind(self.kind())
    }

    /// The `{kind, message}` object embedded in a failed `TrialResult`.
    pub fn info(&self) -> ErrorInfo {
        ErrorInfo {
            kind: self.kind().to_string(),
            message: self.to_string(),
        }
    }

    /// A `rustls::Error` produced while building a `ClientConfig`/`ServerConfig` or a
    /// `ClientConnection` (malformed CA DER, chain/key mismatch, unsupported protocol version,
    /// ...). These happen before any connection exists and are deterministic for the given
    /// arguments, so they are configuration errors: kind `config`, exit 2 (DESIGN §2.6, §3.6
    /// step 2). Handshake-time TLS errors keep using [`PqbenchError::Tls`] via [`Self::from_io`].
    pub fn config_tls(err: rustls::Error) -> Self {
        Self::Config(format!("tls configuration: {err}"))
    }

    /// Map an `io::Error` returned by a socket operation or by
    /// `complete_io` to the right variant: timeouts become [`PqbenchError::Timeout`],
    /// an `InvalidData` error carrying a `rustls::Error` becomes [`PqbenchError::Tls`],
    /// everything else is [`PqbenchError::Io`].
    pub fn from_io(err: std::io::Error, budget: Duration) -> Self {
        use std::io::ErrorKind;
        match err.kind() {
            ErrorKind::TimedOut | ErrorKind::WouldBlock => Self::Timeout(budget),
            ErrorKind::InvalidData => match err
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<rustls::Error>())
            {
                Some(tls) => Self::Tls(tls.clone()),
                None => Self::Io(err),
            },
            _ => Self::Io(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_and_exit_codes() {
        assert_eq!(PqbenchError::Config("x".into()).kind(), "config");
        assert_eq!(PqbenchError::Config("x".into()).exit_code(), 2);
        assert_eq!(
            PqbenchError::GroupUnavailable {
                config: "pq_only",
                group: "MLKEM768"
            }
            .exit_code(),
            2
        );
        assert_eq!(
            PqbenchError::Timeout(Duration::from_secs(1)).kind(),
            "timeout"
        );
        assert_eq!(PqbenchError::Timeout(Duration::from_secs(1)).exit_code(), 3);
        assert_eq!(
            PqbenchError::HelloRetryRequest { kind: "x".into() }.kind(),
            "hello_retry_request"
        );
        assert_eq!(
            PqbenchError::KexMismatch {
                expected: "X25519",
                got: "MLKEM768".into(),
                codepoint: 0x0201
            }
            .exit_code(),
            1
        );
        assert_eq!(PqbenchError::Protocol("p".into()).kind(), "protocol");
        assert_eq!(exit_code_for_kind("tls"), 1);
        // gen-certs: an ecdsa_p256 generation failure is typed, kind `certgen`, exit 1.
        let cg = PqbenchError::CertGen(rcgen::Error::CouldNotParseCertificate);
        assert_eq!(cg.kind(), "certgen");
        assert_eq!(cg.exit_code(), 1);
        assert!(cg.to_string().starts_with("certificate generation: "));
    }

    #[test]
    fn configuration_phase_tls_errors_are_config() {
        let e =
            PqbenchError::config_tls(rustls::Error::General("keys may not be consistent".into()));
        assert_eq!(e.kind(), "config");
        assert_eq!(e.exit_code(), 2);
        assert!(matches!(e, PqbenchError::Config(_)));
        let text = e.to_string();
        assert!(
            text.starts_with("configuration: tls configuration: "),
            "{text}"
        );
        assert!(text.contains("keys may not be consistent"), "{text}");
        // Handshake-time errors are still `tls` / exit 1.
        let hs: PqbenchError = rustls::Error::General("alert".into()).into();
        assert_eq!(hs.kind(), "tls");
        assert_eq!(hs.exit_code(), 1);
    }

    #[test]
    fn io_mapping() {
        let e = std::io::Error::new(std::io::ErrorKind::WouldBlock, "x");
        assert!(matches!(
            PqbenchError::from_io(e, Duration::from_millis(5)),
            PqbenchError::Timeout(_)
        ));
        let tls = rustls::Error::General("boom".into());
        let e = std::io::Error::new(std::io::ErrorKind::InvalidData, tls);
        let mapped = PqbenchError::from_io(e, Duration::from_millis(5));
        assert_eq!(mapped.kind(), "tls");
        assert!(mapped.to_string().contains("boom"));
        let e = std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "refused");
        assert_eq!(
            PqbenchError::from_io(e, Duration::from_millis(5)).kind(),
            "io"
        );
    }

    #[test]
    fn info_shape() {
        let info = PqbenchError::Protocol("bad".into()).info();
        assert_eq!(info.kind, "protocol");
        assert_eq!(info.message, "protocol: bad");
    }
}
