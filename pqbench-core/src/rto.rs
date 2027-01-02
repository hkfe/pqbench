//! The comparative **recovery arm**: a per-socket TCP retransmission-timeout floor
//! (`TCP_RTO_MIN_US`), applied for the duration of the handshake only.
//!
//! The claim under test (docs/RESEARCH-DIRECTION.md, HS-RTO) is that the post-quantum
//! certificate's loss cost is dominated by TCP's RTO *floor*, not by bandwidth. Linux's
//! floor is `TCP_RTO_MIN = HZ/5` = 200 ms, orders of magnitude above the path RTT at the
//! low end of the sweep grid. [`RecoveryArm::RtoLow`] lowers it for one handshake;
//! [`RecoveryArm::Base`] is the control and performs **no** `setsockopt` at all, so its TCP
//! behaviour is bit-identical to a build without this module.
//!
//! Everything read back from the socket is recorded in the `TrialResult` (`recovery`), so the
//! dataset itself proves which arm each trial ran and at what floor.
//!
//! # The floor must be installed BEFORE the SYN exchange
//!
//! Linux does not apply `rto_min` to the RTO directly: it floors the RTT-*variance* term
//! (`tcp_rtt_estimator`: on the FIRST sample `rttvar = max(mdev, tcp_rto_min_us(sk))`, and on each
//! later RTT-window rollover `rttvar` decays toward `mdev_max` by a quarter), and
//! `RTO = srtt/8 + rttvar`. A connection's first RTT sample is the SYN/SYN-ACK exchange — which has
//! already happened by the time `connect()` returns or `accept()` hands over a socket. Lowering the
//! floor only then leaves `rttvar` pinned at the OLD floor, and a handshake is far too short for the
//! quarter-per-window decay to work it down. Measured on this machine over loopback, floor
//! 200 000 -> 8 000 us installed after `accept`:
//!
//! ```text
//! tcpi_rto after 1..6 round trips: 204000 156000 120000 92000 72000 56000 us   (never 8000)
//! ```
//!
//! whereas with the floor installed on the LISTENER before `accept` and on the client socket before
//! `connect`, `tcpi_rto` is 8 000-12 000 us from the first sample onwards. So [`RecoveryArm::RtoLow`]
//! installs the floor on the listening socket (accepted sockets inherit it) and on a socket created
//! before `connect` ([`connect_with_floor`]), and then CONFIRMS it on the accepted / connected
//! socket ([`confirm`]) — which is both the value recorded per trial and the fallback path if a
//! kernel ever stops propagating the option across `accept`.

use std::os::fd::RawFd;

/// `TCP_RTO_MIN_US` — get/set the per-socket minimum retransmission timeout, in
/// MICROSECONDS. Added to Linux in 6.15 (upstream f38805c5d26f, `tcp: support TCP_RTO_MIN_US for
/// set/getsockopt use`; absent from the v6.14 uapi header, present in v6.15's).
///
/// `libc` 0.2.189 (the version pinned in `Cargo.lock`) does **not** export it, so the value
/// is spelled out here. Read from this machine's kernel uapi header:
///
/// ```text
/// /usr/include/linux/tcp.h:142:#define TCP_RTO_MAX_MS  44  /* max rto time in ms */
/// /usr/include/linux/tcp.h:143:#define TCP_RTO_MIN_US  45  /* min rto time in us */
/// ```
pub const TCP_RTO_MIN_US: libc::c_int = 45;

/// Whether this platform has `TCP_RTO_MIN_US` at all, i.e. whether the `rto_low` arm can run here
/// (DESIGN.md §13.32).
///
/// The option number 45 is Linux's. On any other kernel it is either unassigned or means something
/// else entirely — Darwin's `IPPROTO_TCP` namespace has no `rto_min` knob of any kind — so off
/// Linux this module refuses to touch a socket rather than write 45 and hope. [`read_rto_min_us`]
/// then reports `None` and [`set_rto_min_us`] an `Unsupported` error, which [`apply`] turns into
/// `RecoveryInfo::error` and the handshake into a hard configuration failure (exit 2): an `rto_low`
/// trial that quietly ran at the kernel default would poison the comparison.
///
/// The `base` arm — the control, and the arm every published measurement uses — is unaffected: it
/// performs no `setsockopt`, and simply records `default_us: null` off Linux.
pub const RTO_MIN_US_SUPPORTED: bool = cfg!(target_os = "linux");

/// Default floor for [`RecoveryArm::RtoLow`], in microseconds (8 ms).
///
/// Why 8 ms:
///
/// * **It is the smallest floor this kernel can express.** Linux stores `rto_min` in jiffies and
///   rounds up, and rejects anything that rounds to fewer than two of them. Measured on this
///   machine (`CONFIG_HZ=250`, 4 ms per jiffy): 4 000 us and below are `EINVAL`, 4 001..8 000 us
///   all read back as 8 000 us, and the ceiling is `net.ipv4.tcp_rto_min_us` = 200 000 us (so the
///   option can only ever LOWER the floor). Asking for less than 8 ms is not expressible.
/// * **It is the value the research direction names as the baseline to beat**
///   (docs/RESEARCH-DIRECTION.md: "a static 8 ms floor on both sockets removes 20.0 % of all
///   measured excess latency for free, which is the baseline this project must beat"), so this
///   arm measures exactly that figure rather than a nearby number nobody has a prediction for.
/// * **It binds at every RTT in the grid.** Linux applies `rto_min` as a floor on the RTT
///   *variance* term, not on the RTO itself (`tcp_rtt_estimator`:
///   `rttvar = max(mdev, tcp_rto_min_us(sk))`, then `RTO = srtt + rttvar`), so the effect is
///   additive: across the 0/20/50/100/200 ms grid the RTO drops from ~200 ms + RTT to ~8 ms + RTT.
///   A floor picked at, say, 20 ms would only shave the same constant less aggressively; nothing
///   in the grid makes 8 ms non-binding.
/// * **The cost is spurious retransmissions, and that is measured, not assumed.** At the 0 ms
///   cell an 8 ms RTO is only ~8 ms above a scheduler hiccup, so `tcpi_dsack_dups`
///   ([`crate::tcpinfo::TcpInfoSummary`]) is recorded per trial and every arm keeps a 0 %-loss
///   cell as its control: run #1 saw zero retransmissions there, so any duplicate at 0 % loss is
///   a pure harm signal.
///
/// It is a CLI parameter (`--rto-min-us`), not a hard-coded constant, so a follow-up run can
/// sweep 8 / 12 / 20 ms without a rebuild.
pub const DEFAULT_RTO_MIN_US: u32 = 8_000;

/// Which recovery behaviour a trial ran with. CLI spelling is `rto_low` (underscore), matching
/// the `pq_only` precedent in [`crate::config::KeyExchangeConfig`].
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    Hash,
    clap::ValueEnum,
    serde::Serialize,
    serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryArm {
    /// Control: the socket is left exactly as the kernel configured it.
    #[default]
    #[value(name = "base")]
    Base,
    /// Intervention: lower `TCP_RTO_MIN_US` for the handshake, then put the default back.
    #[value(name = "rto_low")]
    RtoLow,
    /// Intervention (DESIGN.md §13.39, the "TLP-only floor"): the CLIENT lowers `TCP_RTO_MIN_US`
    /// AFTER `connect()` returns -- so the RTO estimator has already seeded its variance term from
    /// the SYN sample under the kernel default -- and puts the default back on the first read that
    /// returns server bytes. Linux's tail loss probe reads the floor LIVE
    /// (`tcp_schedule_loss_probe`), so only the probe timer moves; the server is left as on
    /// [`RecoveryArm::Base`]. See [`crate::tlp_floor`].
    #[value(name = "tlp_floor_c")]
    TlpFloorC,
    /// [`RecoveryArm::TlpFloorC`] plus the same late floor on the SERVER's accepted socket, held
    /// until the client's next flight (its Finished, which cumulatively acknowledges the whole
    /// server flight) is read, then restored.
    #[value(name = "tlp_floor_cs")]
    #[serde(rename = "tlp_floor_cs")]
    TlpFloorCS,
    /// Server-side record-aware ACK withholding (DESIGN.md §13.40). The intervention is a tc/BPF
    /// program on the server's veth, installed and switched by the Python orchestrator; neither
    /// `pqbench-core` process touches a socket, so on this side the arm is a TAG only and both
    /// peers run exactly the `base` code path.
    #[value(name = "ack_hold")]
    AckHold,
    /// Stock delayed-ACK baseline for `ack_hold` (DESIGN.md §13.40): the SERVER puts its socket in
    /// delayed-ACK (pingpong) mode with `TCP_QUICKACK = 0` -- on the listener before `accept` and
    /// again on the accepted socket -- so it does not quick-ACK the first ClientHello segment.
    /// See [`crate::delack`]. The client runs the `base` code path.
    #[value(name = "delack_srv")]
    DelackSrv,
    /// [`RecoveryArm::AckHold`] AND [`RecoveryArm::TlpFloorCS`] (DESIGN.md §13.44): the server-side
    /// tc ACK withholding (a tag on this side) plus both peers' late floors. The hold repairs a lost
    /// multi-segment ClientHello tail; the floor repairs a lost one-segment hello and a lost
    /// server-flight tail.
    #[value(name = "ack_hold_tlp_floor_cs")]
    #[serde(rename = "ack_hold_tlp_floor_cs")]
    AckHoldTlpFloorCS,
    /// Intervention (DESIGN.md §13.42): the client follows its ClientHello with a dummy TLS 1.3
    /// `change_cipher_spec` record in its OWN TCP segment (the "tail guard", [`crate::tail_guard`]);
    /// every socket option is left exactly as on [`RecoveryArm::Base`].
    #[value(name = "tail_guard")]
    TailGuard,
    /// The tail guard AND the lowered pre-SYN `TCP_RTO_MIN_US` floor of [`RecoveryArm::RtoLow`].
    #[value(name = "tail_guard_rto_low")]
    TailGuardRtoLow,
    /// The tail guard AND the client's late floor of [`RecoveryArm::TlpFloorC`]. Combined arms are
    /// one enum value each, decomposed by the predicates below (DESIGN.md §13.42).
    #[value(name = "tail_guard_tlp_floor_c")]
    TailGuardTlpFloorC,
    /// The tail guard AND both peers' late floors of [`RecoveryArm::TlpFloorCS`].
    #[value(name = "tail_guard_tlp_floor_cs")]
    #[serde(rename = "tail_guard_tlp_floor_cs")]
    TailGuardTlpFloorCS,
    /// The tail guard AND the server-side ACK withholding of [`RecoveryArm::AckHold`] (a tc
    /// program the orchestrator installs; on this side only the client's guard differs from `base`).
    #[value(name = "tail_guard_ack_hold")]
    TailGuardAckHold,
    /// The tail guard AND the delayed-ACK server of [`RecoveryArm::DelackSrv`] (the `ack_hold`
    /// baseline, so the guard x ack_hold factorial has its own control).
    #[value(name = "tail_guard_delack_srv")]
    TailGuardDelackSrv,
    /// The tail guard AND [`RecoveryArm::AckHoldTlpFloorCS`].
    #[value(name = "tail_guard_ack_hold_tlp_floor_cs")]
    #[serde(rename = "tail_guard_ack_hold_tlp_floor_cs")]
    TailGuardAckHoldTlpFloorCS,
    /// The repaired [`RecoveryArm::AckHold`] (DESIGN.md §13.45, exploratory): the same tc program
    /// with its fresh-head gate on, so the partial ACK is withheld only when the ClientHello head
    /// arrived right behind the handshake-completing ACK (never for a head the client re-sent by
    /// RTO). A TAG on this side, like `ack_hold`.
    #[value(name = "ack_hold2")]
    #[serde(rename = "ack_hold2")]
    AckHold2,
    /// The tail guard AND [`RecoveryArm::AckHold2`].
    #[value(name = "tail_guard_ack_hold2")]
    #[serde(rename = "tail_guard_ack_hold2")]
    TailGuardAckHold2,
    /// Server-flight trailer (DESIGN.md §13.47; SIDE-PROPOSAL Tier 1 #2): right after its first
    /// flight the SERVER writes one ack-eliciting 0.5-RTT application-data record (1 byte of
    /// plaintext, 23 B on the wire) in its OWN segment -- the flight's writes carry `MSG_EOR`, so
    /// the kernel cannot append the trailer to the flight's last skb. A lost flight tail then
    /// shows up at the client as a SACK hole that RACK repairs in about one RTT, instead of the
    /// server's tail-loss probe / RTO. The client runs the `base` code path.
    #[value(name = "srv_trailer")]
    #[serde(rename = "srv_trailer")]
    SrvTrailer,
}

impl RecoveryArm {
    /// Every arm, in declaration order (the CLI / database spelling is [`RecoveryArm::as_str`]).
    #[cfg_attr(not(test), allow(dead_code))]
    pub const ALL: [Self; 17] = [
        Self::Base,
        Self::RtoLow,
        Self::TlpFloorC,
        Self::TlpFloorCS,
        Self::AckHold,
        Self::DelackSrv,
        Self::AckHoldTlpFloorCS,
        Self::TailGuard,
        Self::TailGuardRtoLow,
        Self::TailGuardTlpFloorC,
        Self::TailGuardTlpFloorCS,
        Self::TailGuardAckHold,
        Self::TailGuardDelackSrv,
        Self::TailGuardAckHoldTlpFloorCS,
        Self::AckHold2,
        Self::TailGuardAckHold2,
        Self::SrvTrailer,
    ];

    /// The arm name as it appears in JSON, the CLI and the database: `base` | `rto_low` |
    /// `tlp_floor_c` | `tlp_floor_cs` | `ack_hold` | `delack_srv`, and `tail_guard` plus
    /// `tail_guard_<X>` for each non-control `X` of those.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Base => "base",
            Self::RtoLow => "rto_low",
            Self::TlpFloorC => "tlp_floor_c",
            Self::TlpFloorCS => "tlp_floor_cs",
            Self::AckHold => "ack_hold",
            Self::DelackSrv => "delack_srv",
            Self::AckHoldTlpFloorCS => "ack_hold_tlp_floor_cs",
            Self::TailGuard => "tail_guard",
            Self::TailGuardRtoLow => "tail_guard_rto_low",
            Self::TailGuardTlpFloorC => "tail_guard_tlp_floor_c",
            Self::TailGuardTlpFloorCS => "tail_guard_tlp_floor_cs",
            Self::TailGuardAckHold => "tail_guard_ack_hold",
            Self::TailGuardDelackSrv => "tail_guard_delack_srv",
            Self::TailGuardAckHoldTlpFloorCS => "tail_guard_ack_hold_tlp_floor_cs",
            Self::AckHold2 => "ack_hold2",
            Self::TailGuardAckHold2 => "tail_guard_ack_hold2",
            Self::SrvTrailer => "srv_trailer",
        }
    }

    /// Whether this arm installs the lowered `TCP_RTO_MIN_US` floor BEFORE the SYN (`rto_low`,
    /// `tail_guard_rto_low`). Every pre-SYN RTO code path in this module and in the handshakers
    /// branches on THIS, so an arm that does not (`base`, the late-floor `tlp_floor_*` arms, the
    /// arms whose intervention lives elsewhere: `ack_hold` in tc, `delack_srv` in `TCP_QUICKACK`,
    /// `tail_guard` in the client's write path) connects with the control's socket code byte for
    /// byte.
    pub fn lowers_rto_floor(self) -> bool {
        matches!(self, Self::RtoLow | Self::TailGuardRtoLow)
    }

    /// Whether the CLIENT installs the late, ClientHello-scoped floor ([`crate::tlp_floor`]):
    /// set after `connect()` returns, restored on the first read of server bytes. Disjoint from
    /// [`RecoveryArm::lowers_rto_floor`], so these arms connect exactly like `base`.
    pub fn late_floor_client(self) -> bool {
        matches!(
            self,
            Self::TlpFloorC
                | Self::TlpFloorCS
                | Self::AckHoldTlpFloorCS
                | Self::TailGuardTlpFloorC
                | Self::TailGuardTlpFloorCS
                | Self::TailGuardAckHoldTlpFloorCS
        )
    }

    /// Whether the SERVER installs the late floor on its accepted socket ([`crate::tlp_floor`]),
    /// restored when the client's next flight is read.
    pub fn late_floor_server(self) -> bool {
        matches!(
            self,
            Self::TlpFloorCS
                | Self::AckHoldTlpFloorCS
                | Self::TailGuardTlpFloorCS
                | Self::TailGuardAckHoldTlpFloorCS
        )
    }

    /// True for the arms whose server puts its socket in delayed-ACK mode (`TCP_QUICKACK = 0`).
    pub fn delays_server_acks(self) -> bool {
        matches!(self, Self::DelackSrv | Self::TailGuardDelackSrv)
    }

    /// True for the arms whose intervention includes the server-side tc/BPF ACK withholding. A
    /// TAG on this side: the orchestrator installs the program, neither process acts on it.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn holds_server_acks(self) -> bool {
        matches!(
            self,
            Self::AckHold
                | Self::AckHoldTlpFloorCS
                | Self::TailGuardAckHold
                | Self::TailGuardAckHoldTlpFloorCS
                | Self::AckHold2
                | Self::TailGuardAckHold2
        )
    }

    /// Whether the SERVER sends the one-record trailer in its own segment right after its first
    /// flight (`srv_trailer`, DESIGN.md §13.47). Disjoint from every other predicate.
    pub fn sends_srv_trailer(self) -> bool {
        matches!(self, Self::SrvTrailer)
    }

    /// Whether the client sends the tail guard ([`crate::tail_guard`]) after its ClientHello.
    /// Orthogonal to every other predicate: each `tail_guard_X` arm is `X` plus the guard.
    pub fn sends_tail_guard(self) -> bool {
        self.without_tail_guard() != self
    }

    /// The arm without its tail guard: `tail_guard_X` -> `X` (`tail_guard` -> `base`), any other
    /// arm -> itself. The guard's factorial partner.
    pub fn without_tail_guard(self) -> Self {
        match self {
            Self::TailGuard => Self::Base,
            Self::TailGuardRtoLow => Self::RtoLow,
            Self::TailGuardTlpFloorC => Self::TlpFloorC,
            Self::TailGuardTlpFloorCS => Self::TlpFloorCS,
            Self::TailGuardAckHold => Self::AckHold,
            Self::TailGuardDelackSrv => Self::DelackSrv,
            Self::TailGuardAckHoldTlpFloorCS => Self::AckHoldTlpFloorCS,
            Self::TailGuardAckHold2 => Self::AckHold2,
            other => other,
        }
    }
}

/// What the recovery arm actually did to this socket — the audit trail of one trial.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RecoveryInfo {
    /// The arm this trial ran.
    pub arm: RecoveryArm,
    /// The floor the CLI asked for; `None` on an arm that does not lower the floor
    /// ([`RecoveryArm::lowers_rto_floor`]), which asks for nothing.
    pub requested_us: Option<u32>,
    /// `getsockopt(TCP_RTO_MIN_US)` BEFORE anything was written: the kernel default (200 000 on
    /// a stock Linux, i.e. `TCP_RTO_MIN = HZ/5`).
    pub default_us: Option<u32>,
    /// `getsockopt(TCP_RTO_MIN_US)` AFTER the set: the floor the handshake ACTUALLY ran with.
    /// The kernel stores the value in jiffies and rounds up, so this need not equal
    /// `requested_us` (4 ms granularity at `CONFIG_HZ=250`).
    pub applied_us: Option<u32>,
    /// `getsockopt(TCP_RTO_MIN_US)` after the floor was put back; equals `default_us` when the
    /// restore worked.
    pub restored_us: Option<u32>,
    /// True when the floor had to be installed on the accepted / connected socket because it was
    /// NOT already there — i.e. the SYN/SYN-ACK RTT sample was taken under the kernel default and
    /// this trial's RTO is only partly lowered. Must be `false` for every `rto_low` trial of a
    /// clean run; see the module docs.
    pub late_set: bool,
    /// The first `setsockopt` / `getsockopt` failure, if any.
    pub error: Option<String>,
    /// `delack_srv` only (server side; `None` everywhere else): the delayed-ACK audit trail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delack: Option<crate::delack::DelackInfo>,
    /// `srv_trailer` only (server side; `None` everywhere else): what the trailer wrote.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub srv_trailer: Option<SrvTrailerInfo>,
}

/// The `srv_trailer` arm's audit trail (server side), the arm's kill-switch evidence.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SrvTrailerInfo {
    /// Trailer records written (1 on a handshake that got past its first flight, else 0).
    pub records_sent: u32,
    /// TLS bytes of the trailer record(s) handed to the socket (23 for one 1-byte record).
    pub bytes_sent: u64,
    /// Flight + trailer writes that asked for `MSG_EOR`.
    pub eor_requested_writes: u64,
    /// ... of which the kernel accepted `MSG_EOR` on (equal to the above on Linux).
    pub eor_writes: u64,
}

impl RecoveryInfo {
    /// A `base`-arm record that never touched a socket (used by the pre-connection results).
    pub fn base() -> Self {
        Self::default()
    }

    /// True when the arm asked for a floor and the kernel did not give it one.
    ///
    /// "Asked" is [`RecoveryArm::lowers_rto_floor`] OR a `requested_us` on this socket: the late
    /// floor of the `tlp_floor_*` arms ([`apply_late`]) is installed by one peer only on
    /// `tlp_floor_c`, so the arm alone does not say whether THIS process asked for anything.
    pub fn failed(&self) -> bool {
        if self.delack.as_ref().is_some_and(|d| d.error.is_some()) {
            return true;
        }
        (self.arm.lowers_rto_floor() || self.requested_us.is_some())
            && (self.error.is_some() || self.applied_us.is_none())
    }
}

/// `getsockopt(fd, IPPROTO_TCP, TCP_RTO_MIN_US)` in microseconds. `None` (never `Err`) on any
/// failure, so a kernel without the option can never panic a trial.
pub fn read_rto_min_us(fd: RawFd) -> Option<u32> {
    if fd < 0 || !RTO_MIN_US_SUPPORTED {
        return None;
    }
    let mut value: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `value` is a valid, writable c_int and `len` holds its size; the kernel writes at
    // most `len` bytes into it and updates `len`.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            TCP_RTO_MIN_US,
            (&raw mut value).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if rc != 0 || (len as usize) < std::mem::size_of::<libc::c_int>() {
        return None;
    }
    u32::try_from(value).ok()
}

/// `setsockopt(fd, IPPROTO_TCP, TCP_RTO_MIN_US, us)`.
///
/// The kernel rejects (`EINVAL`) anything that rounds to fewer than two jiffies (>4 ms at
/// `CONFIG_HZ=250`) or exceeds `net.ipv4.tcp_rto_min_us` — i.e. the option can only ever
/// *lower* the floor. Use [`read_rto_min_us`] afterwards for the value that took effect.
pub fn set_rto_min_us(fd: RawFd, us: u32) -> std::io::Result<()> {
    if !RTO_MIN_US_SUPPORTED {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "TCP_RTO_MIN_US is a Linux-only socket option (6.15+); the rto_low arm cannot run on \
             this platform",
        ));
    }
    let value = libc::c_int::try_from(us)
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    // SAFETY: `value` is a valid, initialised c_int and the length passed is exactly its size.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            TCP_RTO_MIN_US,
            (&raw const value).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Install the arm's floor on `fd` and report what the socket says afterwards.
///
/// The default is read on BOTH arms (a read-only `getsockopt`, outside every timed window) so
/// every row of the dataset carries the floor its trial ran with. On [`RecoveryArm::Base`] that
/// read is the only syscall: no socket state is changed.
pub fn apply(fd: RawFd, arm: RecoveryArm, requested_us: u32) -> RecoveryInfo {
    let mut info = RecoveryInfo {
        arm,
        default_us: read_rto_min_us(fd),
        ..RecoveryInfo::default()
    };
    if !arm.lowers_rto_floor() {
        info.applied_us = info.default_us;
        return info;
    }
    info.requested_us = Some(requested_us);
    match set_rto_min_us(fd, requested_us) {
        Ok(()) => {
            info.applied_us = read_rto_min_us(fd);
            if info.applied_us.is_none() {
                info.error = Some("getsockopt TCP_RTO_MIN_US failed after the set".to_string());
            }
        }
        Err(e) => {
            info.error = Some(format!("setsockopt TCP_RTO_MIN_US={requested_us}: {e}"));
        }
    }
    info
}

/// Confirm the arm on the socket the handshake will actually run on (the accepted or connected
/// one) and record the value IT reports.
///
/// On [`RecoveryArm::Base`] this is a read. On [`RecoveryArm::RtoLow`] the floor is normally
/// already there — inherited across `accept`, or set before `connect` — and this is also just a
/// read; if it is not, the floor is installed here and `late_set` records that the SYN exchange
/// ran under the kernel default (see the module docs for why that matters).
pub fn confirm(fd: RawFd, info: &mut RecoveryInfo) {
    let found = read_rto_min_us(fd);
    if info.default_us.is_none() {
        info.default_us = found;
    }
    let Some(want) = info.requested_us else {
        info.applied_us = found;
        return;
    };
    if found == Some(want) {
        info.applied_us = found;
        return;
    }
    info.late_set = true;
    match set_rto_min_us(fd, want) {
        Ok(()) => {
            info.applied_us = read_rto_min_us(fd);
            if info.applied_us.is_none() && info.error.is_none() {
                info.error = Some("getsockopt TCP_RTO_MIN_US failed after the set".to_string());
            }
        }
        Err(e) => {
            info.applied_us = None;
            if info.error.is_none() {
                info.error = Some(format!("setsockopt TCP_RTO_MIN_US={want}: {e}"));
            }
        }
    }
}

/// Create a socket with the `rto_low` floor ALREADY installed and connect it, so the SYN/SYN-ACK
/// RTT sample is taken under the low floor (see the module docs).
///
/// Only the arms that lower the floor ([`RecoveryArm::lowers_rto_floor`]) use this; the others keep
/// `TcpStream::connect_timeout` untouched, so the control path is byte-for-byte the code that ran
/// before the arms existed. `arm` is recorded in the returned [`RecoveryInfo`]; passing an arm that
/// does not lower the floor is a caller bug and installs nothing.
/// A `setsockopt` failure comes back in the [`RecoveryInfo`] (so the caller fails the trial with a
/// configuration error), never as an `Err` — `Err` is reserved for real socket and connect failures.
/// The returned stream is blocking, exactly like `connect_timeout`'s.
pub fn connect_with_floor(
    addr: &std::net::SocketAddr,
    timeout: std::time::Duration,
    arm: RecoveryArm,
    rto_min_us: u32,
) -> std::io::Result<(std::net::TcpStream, RecoveryInfo)> {
    use std::os::fd::FromRawFd;

    let domain = match addr {
        std::net::SocketAddr::V4(_) => libc::AF_INET,
        std::net::SocketAddr::V6(_) => libc::AF_INET6,
    };
    // `SOCK_CLOEXEC` / `SOCK_NONBLOCK` are Linux (and *BSD) extensions to socket(2)'s type
    // argument; Darwin has neither name, so there the same two properties are set with `fcntl`
    // immediately after the socket exists (DESIGN.md §13.32). Linux keeps the atomic form.
    #[cfg(target_os = "linux")]
    let sock_type = libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
    #[cfg(not(target_os = "linux"))]
    let sock_type = libc::SOCK_STREAM;
    // SAFETY: a plain socket(2) with constant arguments.
    let fd = unsafe { libc::socket(domain, sock_type, libc::IPPROTO_TCP) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh, exclusively owned socket; the stream owns it from here, so every
    // return below closes it exactly once.
    let stream = unsafe { std::net::TcpStream::from_raw_fd(fd) };
    #[cfg(not(target_os = "linux"))]
    {
        set_cloexec(fd)?;
        set_nonblocking(fd, true)?;
    }

    let info = apply(fd, arm, rto_min_us);
    if info.failed() {
        return Ok((stream, info));
    }

    let (storage, len) = sockaddr_of(addr);
    // SAFETY: `storage` holds a sockaddr of `len` bytes for this socket's family.
    let rc = unsafe { libc::connect(fd, (&raw const storage).cast::<libc::sockaddr>(), len) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(err);
        }
        if !wait_writable(fd, timeout)? {
            return Err(std::io::Error::from(std::io::ErrorKind::TimedOut));
        }
        if let Some(code) = socket_error(fd) {
            return Err(std::io::Error::from_raw_os_error(code));
        }
    }
    set_nonblocking(fd, false)?;
    Ok((stream, info))
}

fn sockaddr_of(addr: &std::net::SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: an all-zero sockaddr_storage is a valid, inert value; the family-specific fields are
    // written through a correctly typed pointer below.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    match addr {
        std::net::SocketAddr::V4(v4) => {
            let sin = libc::sockaddr_in {
                // The BSD socket structs carry their own length byte; Linux's do not have the
                // field at all (DESIGN.md §13.32). `connect(2)` is given the length explicitly
                // either way, so this is only about satisfying the struct's own definition.
                #[cfg(not(target_os = "linux"))]
                sin_len: std::mem::size_of::<libc::sockaddr_in>() as u8,
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: v4.port().to_be(),
                // `octets()` is already network order, so reading them as native bytes gives the
                // in-memory value `s_addr` wants.
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            // SAFETY: sockaddr_storage is large enough and aligned for sockaddr_in.
            unsafe { (&raw mut storage).cast::<libc::sockaddr_in>().write(sin) };
            (
                storage,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        }
        std::net::SocketAddr::V6(v6) => {
            let sin6 = libc::sockaddr_in6 {
                #[cfg(not(target_os = "linux"))]
                sin6_len: std::mem::size_of::<libc::sockaddr_in6>() as u8,
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                },
                sin6_scope_id: v6.scope_id(),
            };
            // SAFETY: sockaddr_storage is large enough and aligned for sockaddr_in6.
            unsafe { (&raw mut storage).cast::<libc::sockaddr_in6>().write(sin6) };
            (
                storage,
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            )
        }
    }
}

/// `poll()` one fd for `POLLOUT` (connect completion). `Ok(false)` = the budget ran out.
fn wait_writable(fd: RawFd, timeout: std::time::Duration) -> std::io::Result<bool> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        let ms =
            libc::c_int::try_from(remaining.as_millis().min(i32::MAX as u128)).unwrap_or(i32::MAX);
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        // SAFETY: `pfd` is a valid pollfd and nfds is 1.
        let rc = unsafe { libc::poll(&raw mut pfd, 1, ms) };
        if rc > 0 {
            return Ok(true);
        }
        if rc == 0 {
            return Ok(false);
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::Interrupted {
            return Err(err);
        }
        if std::time::Instant::now() >= deadline {
            return Ok(false);
        }
    }
}

/// `getsockopt(SO_ERROR)`: `Some(errno)` when the connect failed, `None` when it succeeded.
fn socket_error(fd: RawFd) -> Option<libc::c_int> {
    let mut value: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `value` is a valid, writable c_int and `len` holds its size.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            (&raw mut value).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Some(
            std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO),
        );
    }
    (value != 0).then_some(value)
}

/// `fcntl(F_SETFD, FD_CLOEXEC)` — the non-atomic stand-in for `SOCK_CLOEXEC` on platforms whose
/// `socket(2)` does not take it (Darwin). Only reachable off Linux; `#[cfg]`-gated so the Linux
/// build is byte-for-byte the code that ran before this module was made portable.
#[cfg(not(target_os = "linux"))]
fn set_cloexec(fd: RawFd) -> std::io::Result<()> {
    // SAFETY: F_GETFD / F_SETFD on an owned fd.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: as above.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn set_nonblocking(fd: RawFd, on: bool) -> std::io::Result<()> {
    // SAFETY: F_GETFL / F_SETFL on an owned fd.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let next = if on {
        flags | libc::O_NONBLOCK
    } else {
        flags & !libc::O_NONBLOCK
    };
    // SAFETY: as above.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, next) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// The late, ClientHello-scoped floor of the `tlp_floor_*` arms ([`crate::tlp_floor`], DESIGN.md
/// §13.39): read the default, lower `TCP_RTO_MIN_US` on an ALREADY-CONNECTED socket, read it back.
///
/// Unlike [`apply`] on `rto_low` this runs AFTER the SYN exchange on purpose: Linux seeded the RTT
/// variance term from the SYN sample under the kernel default (`tcp_rtt_estimator`), so the RTO
/// stays near its base value, while the tail loss probe -- which adds `tcp_rto_min_us(sk)` live
/// each time it is scheduled with one packet out (`tcp_schedule_loss_probe`) -- sees the low floor.
/// `late_set` stays `false`: it flags an UNINTENDED late install of the `rto_low` floor, and here
/// the late install is the design.
///
/// There is no fallback value: a floor the kernel refuses (`EINVAL` below two jiffies or above
/// `net.ipv4.tcp_rto_min_us`, `ENOPROTOOPT` on a kernel without the option, any non-Linux
/// platform) comes back in `error`, which the handshakers turn into a hard `config` failure
/// (exit 2), exactly as for `rto_low` -- a trial never runs with a floor other than the one asked
/// for (modulo the kernel's jiffy rounding, which the read-back records).
pub fn apply_late(fd: RawFd, arm: RecoveryArm, requested_us: u32) -> RecoveryInfo {
    let mut info = RecoveryInfo {
        arm,
        default_us: read_rto_min_us(fd),
        requested_us: Some(requested_us),
        ..RecoveryInfo::default()
    };
    match set_rto_min_us(fd, requested_us) {
        Ok(()) => {
            info.applied_us = read_rto_min_us(fd);
            if info.applied_us.is_none() {
                info.error = Some("getsockopt TCP_RTO_MIN_US failed after the set".to_string());
            }
        }
        Err(e) => {
            info.error = Some(format!("setsockopt TCP_RTO_MIN_US={requested_us}: {e}"));
        }
    }
    info
}

/// Put the floor `apply` found back, so nothing downstream of the handshake (the close, and
/// any future use of this socket) runs with the intervention still installed. A no-op on
/// an arm that does not lower the floor, which never changed anything.
///
/// Also restores the late floor of the `tlp_floor_*` arms (any record with a `requested_us`), and
/// is idempotent: a record whose floor was already put back (`restored_us` set, e.g. by
/// [`crate::tlp_floor::FloorStream`] on the first server bytes) is left alone, so the handshake-end
/// call is a no-op there.
pub fn restore(fd: RawFd, info: &mut RecoveryInfo) {
    if !info.arm.lowers_rto_floor() && info.requested_us.is_none() {
        return;
    }
    if info.restored_us.is_some() {
        return;
    }
    let Some(default_us) = info.default_us else {
        if info.error.is_none() {
            info.error =
                Some("cannot restore TCP_RTO_MIN_US: the default was never read".to_string());
        }
        return;
    };
    match set_rto_min_us(fd, default_us) {
        Ok(()) => info.restored_us = read_rto_min_us(fd),
        Err(e) => {
            if info.error.is_none() {
                info.error = Some(format!("restore TCP_RTO_MIN_US={default_us}: {e}"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};
    use std::os::fd::AsRawFd;

    /// The runtime proof that `TCP_RTO_MIN_US` exists on this kernel: the default reads back as
    /// the documented `TCP_RTO_MIN = HZ/5` = 200 ms, a lower floor is accepted, and
    /// `getsockopt` confirms the socket took it.
    /// Linux only: the values asserted here ARE Linux's kernel behaviour (DESIGN.md §13.32).
    #[cfg(target_os = "linux")]
    #[test]
    fn rto_min_us_round_trips_on_a_connected_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();
        for stream in [&client, &server] {
            let fd = stream.as_raw_fd();
            let default_us = read_rto_min_us(fd).expect("TCP_RTO_MIN_US is not readable");
            assert_eq!(default_us, 200_000, "Linux TCP_RTO_MIN is HZ/5 = 200 ms");
            set_rto_min_us(fd, DEFAULT_RTO_MIN_US).expect("TCP_RTO_MIN_US is not settable");
            let applied = read_rto_min_us(fd).expect("readback after set");
            assert_eq!(applied, DEFAULT_RTO_MIN_US, "8 ms is 2 jiffies at HZ=250");
            assert!(applied < default_us);
            // The kernel rounds UP to a whole jiffy, and refuses anything below two of them:
            // 8 ms really is the lowest floor this kernel can express.
            assert!(set_rto_min_us(fd, 4_000).is_err(), "one jiffy is EINVAL");
            set_rto_min_us(fd, 4_001).unwrap();
            assert_eq!(
                read_rto_min_us(fd),
                Some(8_000),
                "4001 us rounds up to 8 ms"
            );
            // ... and it can only ever LOWER the floor (clamped by net.ipv4.tcp_rto_min_us).
            assert!(set_rto_min_us(fd, default_us + 1).is_err());
            // and it goes back
            set_rto_min_us(fd, default_us).unwrap();
            assert_eq!(read_rto_min_us(fd), Some(default_us));
        }
    }

    /// Linux only: the values asserted here ARE Linux's kernel behaviour (DESIGN.md §13.32).
    #[cfg(target_os = "linux")]
    #[test]
    fn apply_and_restore_record_the_readback() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (_server, _) = listener.accept().unwrap();
        let fd = client.as_raw_fd();

        let mut low = apply(fd, RecoveryArm::RtoLow, DEFAULT_RTO_MIN_US);
        assert_eq!(low.arm, RecoveryArm::RtoLow);
        assert_eq!(low.requested_us, Some(DEFAULT_RTO_MIN_US));
        assert_eq!(low.applied_us, Some(DEFAULT_RTO_MIN_US));
        assert_eq!(low.default_us, Some(200_000));
        assert_eq!(read_rto_min_us(fd), Some(DEFAULT_RTO_MIN_US));
        assert!(!low.failed(), "{:?}", low.error);
        restore(fd, &mut low);
        assert_eq!(low.restored_us, low.default_us);
        assert_eq!(read_rto_min_us(fd), low.default_us);
        assert!(low.error.is_none());
    }

    /// The control arm reads, but never writes: the floor on the socket is untouched.
    #[test]
    fn base_arm_changes_nothing() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (_server, _) = listener.accept().unwrap();
        let fd = client.as_raw_fd();
        let before = read_rto_min_us(fd);

        // `tail_guard` does not touch the RTO floor either: its RTO path IS the control's.
        for arm in [RecoveryArm::Base, RecoveryArm::TailGuard] {
            let mut info = apply(fd, arm, DEFAULT_RTO_MIN_US);
            assert_eq!(info.arm, arm);
            assert_eq!(info.requested_us, None);
            assert_eq!(info.default_us, before);
            assert_eq!(info.applied_us, before);
            assert!(!info.failed());
            restore(fd, &mut info);
            assert_eq!(
                info.restored_us, None,
                "{arm:?} never restores: it never set"
            );
            assert_eq!(read_rto_min_us(fd), before);
        }
    }

    /// A floor the kernel refuses must surface as an error, never as a silently unchanged
    /// socket: `failed()` is what the handshake turns into a hard trial failure.
    /// Linux only: the values asserted here ARE Linux's kernel behaviour (DESIGN.md §13.32).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_rejected_floor_is_reported_not_swallowed() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (_server, _) = listener.accept().unwrap();
        let fd = client.as_raw_fd();
        // 1 us rounds to one jiffy, below the kernel's two-jiffy minimum -> EINVAL.
        let info = apply(fd, RecoveryArm::RtoLow, 1);
        assert!(info.failed());
        assert!(info.error.as_deref().unwrap_or_default().contains("=1"));
        assert_eq!(
            read_rto_min_us(fd),
            Some(200_000),
            "the socket is untouched"
        );
    }

    /// The measurement that decides whether the arm is worth anything: an `rto_min` installed
    /// BEFORE the SYN exchange moves the effective RTO immediately, one installed after it does
    /// not (Linux seeds `rttvar` from the SYN/SYN-ACK sample and only decays it a quarter per RTT
    /// window). This test is the regression guard on the whole design.
    /// Linux only: the values asserted here ARE Linux's kernel behaviour (DESIGN.md §13.32).
    #[cfg(target_os = "linux")]
    #[test]
    fn the_floor_only_moves_the_rto_when_installed_before_the_syn_exchange() {
        fn rto_us(fd: RawFd) -> u32 {
            crate::tcpinfo::read_tcp_info(fd)
                .expect("tcp_info")
                .rto_us
                .expect("tcpi_rto")
        }
        fn exchange(a: &mut TcpStream, b: &mut TcpStream, rounds: usize) {
            use std::io::{Read, Write};
            let mut buf = [0u8; 4096];
            for _ in 0..rounds {
                a.write_all(&[b'x'; 1200]).unwrap();
                let n = b.read(&mut buf).unwrap();
                assert!(n > 0);
                b.write_all(&[b'y'; 1200]).unwrap();
                assert!(a.read(&mut buf).unwrap() > 0);
            }
        }

        // (a) installed AFTER accept / connect: the RTO starts at the old floor and only decays.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        set_rto_min_us(client.as_raw_fd(), DEFAULT_RTO_MIN_US).unwrap();
        set_rto_min_us(server.as_raw_fd(), DEFAULT_RTO_MIN_US).unwrap();
        assert_eq!(
            read_rto_min_us(client.as_raw_fd()),
            Some(DEFAULT_RTO_MIN_US)
        );
        exchange(&mut client, &mut server, 3);
        let late = rto_us(client.as_raw_fd());
        assert!(
            late > 50_000,
            "a floor installed after the SYN exchange should NOT have reached 8 ms yet, got {late} us"
        );
        drop((client, server, listener));

        // (b) installed on the LISTENER before accept and before connect: the RTO is low at once,
        //     and the accepted socket inherits the option across accept().
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let listener_info = apply(
            listener.as_raw_fd(),
            RecoveryArm::RtoLow,
            DEFAULT_RTO_MIN_US,
        );
        assert!(!listener_info.failed(), "{:?}", listener_info.error);
        let (mut client, mut client_info) = connect_with_floor(
            &addr,
            std::time::Duration::from_secs(5),
            RecoveryArm::RtoLow,
            DEFAULT_RTO_MIN_US,
        )
        .unwrap();
        assert!(!client_info.failed(), "{:?}", client_info.error);
        let (mut server, _) = listener.accept().unwrap();
        let mut server_info = listener_info.clone();
        confirm(server.as_raw_fd(), &mut server_info);
        confirm(client.as_raw_fd(), &mut client_info);

        for info in [&client_info, &server_info] {
            assert_eq!(info.applied_us, Some(DEFAULT_RTO_MIN_US));
            assert!(
                !info.late_set,
                "the floor must be in place before the SYN exchange"
            );
            assert!(!info.failed());
        }
        for fd in [client.as_raw_fd(), server.as_raw_fd()] {
            let early = rto_us(fd);
            assert!(
                early < 50_000,
                "a floor installed before the SYN exchange must move the RTO at once, got {early} us"
            );
            assert!(
                early < late,
                "{early} us should beat the late-install {late} us"
            );
        }
        exchange(&mut client, &mut server, 3);
        assert!(rto_us(client.as_raw_fd()) < 50_000);

        // and the default goes back before the socket is used for anything else
        confirm(client.as_raw_fd(), &mut client_info);
        restore(client.as_raw_fd(), &mut client_info);
        assert_eq!(client_info.restored_us, Some(200_000));
        assert_eq!(read_rto_min_us(client.as_raw_fd()), Some(200_000));
    }

    /// `connect_with_floor` must behave like `TcpStream::connect_timeout` on the paths that matter:
    /// a refused connection is an `Err`, and a budget that runs out is `TimedOut`.
    #[test]
    fn connect_with_floor_reports_connect_failures() {
        // A port nobody is listening on: connection refused on loopback. Linux only, because off
        // Linux the floor itself is unusable (DESIGN.md §13.32), so `connect_with_floor` returns
        // the failed `RecoveryInfo` before it ever reaches `connect()` -- which is the behaviour
        // the second half of this test asserts, on every platform.
        #[cfg(target_os = "linux")]
        {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            drop(listener);
            let err = connect_with_floor(
                &addr,
                std::time::Duration::from_secs(2),
                RecoveryArm::RtoLow,
                DEFAULT_RTO_MIN_US,
            )
            .expect_err("a refused connect must be an Err");
            assert_eq!(err.kind(), std::io::ErrorKind::ConnectionRefused, "{err}");
        }
        // an unusable floor never reaches connect(): it comes back in the info, not as an Err
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (stream, info) = connect_with_floor(
            &listener.local_addr().unwrap(),
            std::time::Duration::from_secs(2),
            RecoveryArm::RtoLow,
            1,
        )
        .unwrap();
        assert!(info.failed() && info.error.is_some());
        drop(stream);
    }

    #[test]
    fn bad_fd_never_panics() {
        assert_eq!(read_rto_min_us(-1), None);
        assert!(set_rto_min_us(-1, DEFAULT_RTO_MIN_US).is_err());
        let f = std::fs::File::open("/dev/null").unwrap();
        assert_eq!(read_rto_min_us(f.as_raw_fd()), None);
    }

    /// `confirm` on the control arm is a pure read; on `rto_low` it installs the floor when it is
    /// not already there and says so through `late_set`.
    /// Linux only: the values asserted here ARE Linux's kernel behaviour (DESIGN.md §13.32).
    #[cfg(target_os = "linux")]
    #[test]
    fn confirm_records_the_socket_it_is_given() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (_server, _) = listener.accept().unwrap();
        let fd = client.as_raw_fd();

        let mut base = apply(fd, RecoveryArm::Base, DEFAULT_RTO_MIN_US);
        confirm(fd, &mut base);
        assert_eq!(base.applied_us, Some(200_000));
        assert!(!base.late_set);
        assert_eq!(read_rto_min_us(fd), Some(200_000), "base never writes");

        // an rto_low record whose floor is NOT on this socket: confirm installs it and flags it
        let mut low = RecoveryInfo {
            arm: RecoveryArm::RtoLow,
            requested_us: Some(DEFAULT_RTO_MIN_US),
            default_us: Some(200_000),
            ..RecoveryInfo::default()
        };
        confirm(fd, &mut low);
        assert!(
            low.late_set,
            "the floor was not inherited, confirm must say so"
        );
        assert_eq!(low.applied_us, Some(DEFAULT_RTO_MIN_US));
        // ... and a second confirm is then just a read
        low.late_set = false;
        confirm(fd, &mut low);
        assert!(!low.late_set);
        assert_eq!(low.applied_us, Some(DEFAULT_RTO_MIN_US));
    }

    #[test]
    fn arm_names_are_the_cli_spelling() {
        assert_eq!(RecoveryArm::default(), RecoveryArm::Base);
        assert_eq!(RecoveryArm::Base.as_str(), "base");
        assert_eq!(RecoveryArm::RtoLow.as_str(), "rto_low");
        assert_eq!(RecoveryArm::TlpFloorC.as_str(), "tlp_floor_c");
        assert_eq!(RecoveryArm::TlpFloorCS.as_str(), "tlp_floor_cs");
        assert_eq!(RecoveryArm::AckHold.as_str(), "ack_hold");
        assert_eq!(RecoveryArm::DelackSrv.as_str(), "delack_srv");
        assert_eq!(RecoveryArm::TailGuard.as_str(), "tail_guard");
        assert_eq!(RecoveryArm::TailGuardRtoLow.as_str(), "tail_guard_rto_low");
        assert_eq!(
            RecoveryArm::TailGuardTlpFloorC.as_str(),
            "tail_guard_tlp_floor_c"
        );
        assert_eq!(
            RecoveryArm::TailGuardTlpFloorCS.as_str(),
            "tail_guard_tlp_floor_cs"
        );
        assert_eq!(
            RecoveryArm::TailGuardAckHold.as_str(),
            "tail_guard_ack_hold"
        );
        assert_eq!(
            RecoveryArm::TailGuardDelackSrv.as_str(),
            "tail_guard_delack_srv"
        );
        // only the rto_low arms lower the floor before the SYN; every other arm connects like the
        // control
        assert!(RecoveryArm::RtoLow.lowers_rto_floor());
        for arm in [
            RecoveryArm::Base,
            RecoveryArm::TlpFloorC,
            RecoveryArm::TlpFloorCS,
            RecoveryArm::AckHold,
            RecoveryArm::DelackSrv,
        ] {
            assert!(
                !arm.lowers_rto_floor(),
                "{arm:?} must take the control's socket path"
            );
        }
        assert!(RecoveryArm::DelackSrv.delays_server_acks());
        // Each component as a tuple: (pre-SYN floor, client late floor, server late floor,
        // delayed-ACK server, tc ACK hold, tail guard). A `tail_guard_X` arm is exactly `X` plus the
        // guard, and only the guard arms send one.
        let parts = |a: RecoveryArm| {
            (
                a.lowers_rto_floor(),
                a.late_floor_client(),
                a.late_floor_server(),
                a.delays_server_acks(),
                a.holds_server_acks(),
                a.sends_tail_guard(),
            )
        };
        assert_eq!(
            parts(RecoveryArm::Base),
            (false, false, false, false, false, false)
        );
        assert_eq!(
            parts(RecoveryArm::RtoLow),
            (true, false, false, false, false, false)
        );
        assert_eq!(
            parts(RecoveryArm::TlpFloorC),
            (false, true, false, false, false, false)
        );
        assert_eq!(
            parts(RecoveryArm::TlpFloorCS),
            (false, true, true, false, false, false)
        );
        assert_eq!(
            parts(RecoveryArm::AckHold),
            (false, false, false, false, true, false)
        );
        assert_eq!(
            parts(RecoveryArm::DelackSrv),
            (false, false, false, true, false, false)
        );
        assert_eq!(
            parts(RecoveryArm::AckHoldTlpFloorCS),
            (false, true, true, false, true, false)
        );
        assert_eq!(
            RecoveryArm::AckHoldTlpFloorCS.as_str(),
            "ack_hold_tlp_floor_cs"
        );
        assert_eq!(
            parts(RecoveryArm::AckHold2),
            (false, false, false, false, true, false)
        );
        assert_eq!(RecoveryArm::AckHold2.as_str(), "ack_hold2");
        // srv_trailer touches none of the other components, and only it sends the trailer.
        assert_eq!(
            parts(RecoveryArm::SrvTrailer),
            (false, false, false, false, false, false)
        );
        assert_eq!(RecoveryArm::SrvTrailer.as_str(), "srv_trailer");
        for arm in RecoveryArm::ALL {
            assert_eq!(
                arm.sends_srv_trailer(),
                arm == RecoveryArm::SrvTrailer,
                "{arm:?}"
            );
        }
        for arm in RecoveryArm::ALL {
            let inner = arm.without_tail_guard();
            assert!(!inner.sends_tail_guard(), "{arm:?}");
            if arm.sends_tail_guard() {
                assert_ne!(inner, arm);
                let (a, b, c, d, e, _) = parts(arm);
                let (x, y, z, u, v, _) = parts(inner);
                assert_eq!(
                    (a, b, c, d, e),
                    (x, y, z, u, v),
                    "{arm:?} = {inner:?} + guard"
                );
                assert_eq!(arm.as_str(), {
                    if inner == RecoveryArm::Base {
                        "tail_guard".to_string()
                    } else {
                        format!("tail_guard_{}", inner.as_str())
                    }
                });
            } else {
                assert_eq!(inner, arm);
            }
        }
        // every non-guard arm has exactly one guard partner (srv_trailer, DESIGN.md §13.47, has none)
        for arm in RecoveryArm::ALL
            .iter()
            .filter(|a| !a.sends_tail_guard() && !a.sends_srv_trailer())
        {
            assert_eq!(
                RecoveryArm::ALL
                    .iter()
                    .filter(|g| g.sends_tail_guard() && g.without_tail_guard() == *arm)
                    .count(),
                1,
                "{arm:?}"
            );
        }
        assert!(
            !RecoveryArm::ALL
                .iter()
                .any(|g| g.sends_tail_guard() && g.without_tail_guard() == RecoveryArm::SrvTrailer)
        );
        for arm in RecoveryArm::ALL {
            let json = serde_json::to_string(&arm).unwrap();
            assert_eq!(json, format!("\"{}\"", arm.as_str()));
            assert_eq!(
                serde_json::from_str::<RecoveryArm>(&json).unwrap(),
                arm,
                "round trip"
            );
        }
    }
}
