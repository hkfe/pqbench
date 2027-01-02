-- pqbench SQLite schema (DESIGN.md §9.2). SPEC §4.4 column names are kept verbatim;
-- additions beyond the spec are marked with "+". Every statement is idempotent
-- (IF NOT EXISTS) so ResultRepository.init_schema() may run on an existing database.
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS runs (
  run_id            INTEGER PRIMARY KEY AUTOINCREMENT,
  started_at        TEXT NOT NULL,            -- ISO 8601 UTC
  finished_at       TEXT,
  git_commit        TEXT NOT NULL,
  rustls_version    TEXT NOT NULL,
  provider_version  TEXT NOT NULL,
  kernel_version    TEXT NOT NULL,
  cpu_model         TEXT NOT NULL,
  notes             TEXT NOT NULL DEFAULT '',
  status            TEXT NOT NULL DEFAULT 'running' CHECK (status IN ('running','finished','aborted')),   -- +
  provider_name     TEXT NOT NULL DEFAULT 'aws-lc-rs',   -- +
  wsl_version       TEXT, python_version TEXT, tcpdump_version TEXT, ac_power TEXT, initcwnd INTEGER,      -- +
  capture_point     TEXT NOT NULL DEFAULT 'veth-c-post-qdisc',                                             -- +
  timestamp_precision TEXT NOT NULL DEFAULT 'nano',                                                        -- +
  loss_model        TEXT NOT NULL DEFAULT 'per_direction',                                                 -- +
  delay_model       TEXT NOT NULL DEFAULT 'rtt_split_half_per_direction',                                  -- +
  plan_seed         INTEGER,                  -- +
  warmup_count      INTEGER NOT NULL,         -- +
  repetitions       INTEGER NOT NULL,         -- +
  sweep_config_json TEXT NOT NULL,            -- + SweepConfig.to_json()
  environment_json  TEXT NOT NULL,            -- + EnvironmentInfo.to_json()
  cert_profiles_json TEXT NOT NULL DEFAULT '{}', -- + gen-certs manifest availability {"mldsa44": {"available": bool, "reason": str|null}, ...}
  pqbench_version   TEXT NOT NULL DEFAULT ''  -- +
);
CREATE TABLE IF NOT EXISTS trials (
  trial_id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER NOT NULL REFERENCES runs(run_id),
  profile_id TEXT NOT NULL,
  latency_ms REAL NOT NULL, jitter_ms REAL NOT NULL, loss_pct REAL NOT NULL, mtu INTEGER NOT NULL,
  bandwidth_mbit REAL,                        -- +
  configured_rtt_ms REAL NOT NULL,            -- + (= latency_ms)
  measured_rtt_ms REAL,                       -- ping MEDIAN of the profile block
  measured_rtt_p95_ms REAL, measured_rtt_min_ms REAL, measured_rtt_mdev_ms REAL, ping_replies INTEGER, ping_sent INTEGER,  -- +
  kex_group TEXT NOT NULL,                    -- CONFIG name: classical|hybrid|pq_only (spec column; see decisions)
  kex_group_name TEXT, kex_codepoint INTEGER, -- + negotiated IANA name / codepoint
  cert_profile TEXT NOT NULL, chain_depth INTEGER NOT NULL,
  recovery_arm TEXT NOT NULL DEFAULT 'base' CHECK (recovery_arm IN ('base','rto_low','tlp_floor_c','tlp_floor_cs','ack_hold','delack_srv','ack_hold_tlp_floor_cs','tail_guard','tail_guard_rto_low','tail_guard_tlp_floor_c','tail_guard_tlp_floor_cs','tail_guard_ack_hold','tail_guard_delack_srv','tail_guard_ack_hold_tlp_floor_cs','ack_hold2','tail_guard_ack_hold2','srv_trailer','iw_fit','iw_fit_ack_hold2','iw_fit_srv_trailer','profile')),  -- + schema v3: comparative recovery arm; v5: the tlp_floor arms; v6: ack_hold, delack_srv; v7: tail_guard and the combined tail_guard_<arm> arms; v8: ack_hold_tlp_floor_cs (+ guard); v9: ack_hold2 (+ guard); v10: srv_trailer; v11: iw_fit (+ ack_hold2, srv_trailer); v12: profile
  repetition_index INTEGER NOT NULL, is_warmup INTEGER NOT NULL CHECK (is_warmup IN (0,1)),
  tcp_connect_ns INTEGER, handshake_ns INTEGER, total_ns INTEGER,          -- client-side
  server_handshake_ns INTEGER, server_total_ns INTEGER,                     -- +
  bytes_c2s INTEGER, bytes_s2c INTEGER, client_hello_bytes INTEGER, server_flight_bytes INTEGER,   -- client-side
  server_bytes_c2s INTEGER, server_bytes_s2c INTEGER, server_client_hello_bytes INTEGER, server_server_flight_bytes INTEGER,  -- +
  peer_cert_chain_bytes INTEGER, cert_chain_len INTEGER,                    -- +
  tls_version TEXT, cipher_suite TEXT, handshake_kind TEXT, sni TEXT,       -- +
  packet_count_c2s INTEGER, packet_count_s2c INTEGER, max_packet_size INTEGER, retransmit_count INTEGER,
  data_packet_count_c2s INTEGER, data_packet_count_s2c INTEGER, direction_changes INTEGER,          -- +
  dup_ack_count INTEGER, out_of_order_count INTEGER, foreign_frames INTEGER,                          -- +
  bytes_c2s_wire INTEGER, bytes_s2c_wire INTEGER,                                                    -- +
  client_hello_record_bytes INTEGER, server_flight_payload_bytes INTEGER, server_flight_wire_bytes INTEGER, server_flight_aligned INTEGER,  -- +
  hello_retry_request INTEGER, offered_groups TEXT, selected_group INTEGER, syn_mss INTEGER, syn_to_synack_ns INTEGER,  -- + offered_groups: JSON list, '[]' when unknown
  capture_ok INTEGER, capture_issues TEXT, pcap_path TEXT,  -- + capture_ok/pcap_path NULL when not captured; capture_issues always a JSON list ('[]' when none); use capture_ok IS NULL to find un-captured trials
  tcpdump_captured INTEGER, tcpdump_received_by_filter INTEGER, tcpdump_dropped_by_kernel INTEGER,   -- +
  client_tcpi_total_retrans INTEGER, server_tcpi_total_retrans INTEGER, client_tcpi_snd_mss INTEGER, client_tcpi_snd_cwnd INTEGER, client_tcpi_rtt_us INTEGER,  -- +
  -- + schema v3: the recovery arm's audit trail and outcome counters.  *_rto_min_us is the value
  -- getsockopt(TCP_RTO_MIN_US) READ BACK off the socket the handshake ran on (NOT what was asked
  -- for), so the row proves the floor it actually used.  *_tcpi_dsack_dups is the SAFETY signal:
  -- retransmissions the peer D-SACKed as duplicates, i.e. spurious.  *_tcpi_total_rto[_time_ms] is
  -- the mechanism outcome (timeouts fired / ms spent in RTO), as opposed to total_retrans, which
  -- also counts fast/SACK retransmissions the floor cannot influence.  NULL = not measured.
  client_rto_min_us INTEGER, server_rto_min_us INTEGER, recovery_error TEXT, recovery_late_set INTEGER,
  -- tcpi_rto: the EFFECTIVE retransmission timeout each socket carried at the end of the handshake.
  -- This is the column that proves the arm changed TCP's behaviour and not just a socket option
  -- (measured on this kernel: ~204000 us on `base` vs ~12000 us on `rto_low` at 0 ms RTT).
  client_tcpi_rto_us INTEGER, server_tcpi_rto_us INTEGER,
  client_tcpi_dsack_dups INTEGER, server_tcpi_dsack_dups INTEGER,
  client_tcpi_total_rto INTEGER, server_tcpi_total_rto INTEGER,
  client_tcpi_total_rto_time_ms INTEGER, server_tcpi_total_rto_time_ms INTEGER,
  netem_pkts_c2s INTEGER, netem_drops_c2s INTEGER, netem_pkts_s2c INTEGER, netem_drops_s2c INTEGER, -- + deltas over the trial
  server_port INTEGER, client_port INTEGER,                                                          -- +
  started_at TEXT NOT NULL, wall_clock_ns INTEGER,                                                   -- +
  client_exit_code INTEGER, server_exit_code INTEGER, error_kind TEXT,                               -- +
  client_json TEXT, server_json TEXT,                                                                -- + raw TrialResult lines
  success INTEGER NOT NULL CHECK (success IN (0,1)),
  error_message TEXT,
  -- + schema v4: per-trial FIRST-FLIGHT LOSS ATTRIBUTION (DESIGN.md §13.38), derived from the pcap at
  -- capture time (NULL when no capture).  ch_* = the client's first flight (ClientHello), sf_* = the
  -- server's first flight.  *_segments: data segments in the flight; *_lost_segments: JSON list of the
  -- 0-based indices whose ORIGINAL never reached the tap (netem dropped it; '[]' = none); *_tail_lost:
  -- the last segment was among them (no later segment to trigger SACK, so a timer repairs it);
  -- *_recovery_mode: how the FIRST repair came, by its delay vs the SYN RTT and the sender's tcpi_rto
  -- (fast <= 1.6 RTT, tlp, rto, unknown; NULL = nothing lost); *_recovery_delay_us: that delay.
  -- syn_retransmits / synack_retransmits: extra SYNs / SYN-ACKs seen at the tap; syn_phase_loss: any
  -- repeat, or connect() longer than RTT + 0.5 s (a client SYN dropped before the tap is invisible);
  -- syn_rtt_us: 2 x (SYN-ACK - SYN) at the tap, NULL when either was repeated.  These columns are
  -- APPENDED (not interleaved) so a v3 database migrated with ALTER TABLE has the same column order.
  ch_segments INTEGER, ch_lost_segments TEXT, ch_lost_count INTEGER, ch_head_lost INTEGER, ch_tail_lost INTEGER,
  ch_recovery_mode TEXT CHECK (ch_recovery_mode IN ('fast','tlp','rto','unknown')), ch_recovery_delay_us INTEGER,
  sf_segments INTEGER, sf_lost_segments TEXT, sf_lost_count INTEGER, sf_head_lost INTEGER, sf_tail_lost INTEGER,
  sf_recovery_mode TEXT CHECK (sf_recovery_mode IN ('fast','tlp','rto','unknown')), sf_recovery_delay_us INTEGER,
  syn_retransmits INTEGER, synack_retransmits INTEGER, syn_phase_loss INTEGER, syn_rtt_us INTEGER,
  -- + schema v5: the TLP-only floor's audit trail (DESIGN.md §13.39), NULL on every process that
  -- installed no late floor (both peers off the tlp_floor arms; the server on tlp_floor_c).
  -- *_rto_min_restored_us: TCP_RTO_MIN_US read back AFTER the restore (= the kernel default when it
  -- worked; also filled on rto_low, whose restore is at handshake end).  *_floor_restore_trigger:
  -- first_server_bytes (client) | client_flight (server) | handshake_end (fallback).
  -- client_floor_window_ns: restore time minus the client's first write, i.e. how long the low
  -- floor covered the ClientHello flight.  client_tcpi_rto_at_set_us / _at_restore_us /
  -- client_tcpi_rttvar_at_restore_us: tcpi_rto/tcpi_rttvar right after the floor was installed and
  -- right before it was restored -- the decoupling signature (near base on tlp_floor_c, RTT + ~8 ms
  -- on rto_low).  server_tcpi_unacked_at_restore must be 0 (server flight fully ACKed).
  -- *_floor_before_restore_us: TCP_RTO_MIN_US read back just BEFORE the restore (the floor was still
  -- low).  *_tcpi_backoff_at_restore: non-zero = an RTO fired and doubled the timer, so the trial is
  -- excluded from H2.  server_tcpi_rto_at_set_us: the server's tcpi_rto right after accept() (its RTO
  -- can take a quarter-step BEFORE the restore, see DESIGN.md §13.39).
  -- client_sysctls / server_sysctls: the per-namespace sysctl OVERRIDES the sweep applied for the
  -- block (e.g. the early_retrans=0 ablation), as the JSON object READ BACK from the namespace;
  -- NULL when the sweep set none.  APPENDED after the v4 columns, like them.
  client_rto_min_restored_us INTEGER, server_rto_min_restored_us INTEGER,
  client_floor_restore_trigger TEXT, server_floor_restore_trigger TEXT, client_floor_window_ns INTEGER,
  client_tcpi_rto_at_set_us INTEGER, client_tcpi_rto_at_restore_us INTEGER, client_tcpi_rttvar_at_restore_us INTEGER,
  server_tcpi_rto_at_restore_us INTEGER, server_tcpi_unacked_at_restore INTEGER,
  client_floor_before_restore_us INTEGER, server_floor_before_restore_us INTEGER,
  client_tcpi_backoff_at_restore INTEGER, server_tcpi_rto_at_set_us INTEGER, server_tcpi_backoff_at_restore INTEGER,
  client_sysctls TEXT, server_sysctls TEXT,
  -- + schema v6: the ack_hold arm and the forced-drop cells (DESIGN.md §13.40), APPENDED after v5.
  -- drop_target: the profile's deterministic forced drop (none|ch_seg1|ch_seg2|srv_tail; part of
  -- profile_id when not none).  The rest are the tc programs' per-trial counters, NULL when the sweep
  -- attached no tc programs: drop_done = forced drops performed (0/1); server_acks_withheld = pure
  -- partial ACKs of the ClientHello the server's veth withheld (ack_hold arm; at most 1 per
  -- connection); server_partial_acks_passed = partial ACKs seen and let through (bound reached, SACK,
  -- window expired; counted on the ack_hold arm only); ack_hold_expired = of those, passed because the
  -- 200 ms hold window had elapsed; tc_ch_record_len = the ClientHello record length the server-side
  -- program parsed from the 5-byte TLS header (NULL = it saw no record head).  server_delack /
  -- server_delack_inherited: delack_srv only -- the accepted socket ran in delayed-ACK mode / had
  -- already inherited it from the listener.  OBSERVE-ONLY, on every arm of a tc sweep (no packet
  -- changed): server_partial_acks_seen = pure partial ACKs of the ClientHello the server emitted
  -- (withheld or not); server_first_partial_ack_us = the first one minus the ClientHello head's
  -- arrival at veth-s (NULL = none seen); drop_seq_rel = the forced-dropped segment's sequence
  -- number relative to its sender's ISN + 1; tc_gso_skipped = multi-segment (GSO) skbs the programs
  -- passed untouched (must be 0: offloads are off).
  drop_target TEXT, drop_done INTEGER, server_acks_withheld INTEGER, server_partial_acks_passed INTEGER,
  ack_hold_expired INTEGER, tc_ch_record_len INTEGER, server_delack INTEGER, server_delack_inherited INTEGER,
  server_partial_acks_seen INTEGER, server_first_partial_ack_us INTEGER, drop_seq_rel INTEGER, tc_gso_skipped INTEGER,
  -- + schema v7: the tail guard's audit trail (DESIGN.md §13.42).  tail_guard_variant is the variant
  -- the CLIENT reported running (NULL on every arm without a guard); guard_records_sent /
  -- guard_bytes_sent are what it actually wrote; guard_eor_writes is how many of the ClientHello +
  -- guard writes the kernel accepted MSG_EOR on (the segment-separation guarantee: records_sent + 1
  -- on a clean trial); guard_compat_ccs_suppressed is rustls's own compatibility CCS the guard layer
  -- dropped (1 on a completed handshake); guard_error should always be NULL (a failed guard fails the
  -- trial as config).  pre_reply_ccs_records / pre_reply_ccs_frames come from the CAPTURE: client CCS
  -- records that left before the server's first data frame, and how many of them rode alone in a
  -- frame -- the on-the-wire proof the guard was its own segment (0/0 on base; exact at 0 % loss,
  -- lower bounds under loss because the tap is post-qdisc).  hello_head_ns / hello_tail_ns (CAPTURE):
  -- ns from the first SYN-ACK to the first c2s frame covering the ClientHello's first / last byte --
  -- the ARM-AGNOSTIC tail-loss classifier (a dropped frame never reaches the post-qdisc tap, so its
  -- resend is not flagged as a retransmission; only its lateness is visible, on every arm alike).
  -- NOTE: on the guard arms server_client_hello_bytes INCLUDES the guard record(s) (the server's
  -- counter cannot tell them apart from the hello); compare client_hello_bytes across arms instead.
  tail_guard_variant TEXT, guard_records_sent INTEGER, guard_bytes_sent INTEGER, guard_eor_writes INTEGER,
  guard_compat_ccs_suppressed INTEGER, guard_error TEXT,
  pre_reply_ccs_records INTEGER, pre_reply_ccs_frames INTEGER,
  hello_head_ns INTEGER, hello_tail_ns INTEGER,
  -- (APPENDED after the v6 columns, like them, so a migrated v6 file and a fresh v7 file agree.)
  -- + schema v10: the server-flight trailer's audit trail (DESIGN.md §13.47), APPENDED after v7.
  -- srv_trailer_records / srv_trailer_bytes / srv_trailer_eor_writes: what the SERVER reported writing
  -- on the srv_trailer arm (1 / 23 / flight+trailer writes the kernel accepted MSG_EOR on; NULL on every
  -- other arm -- the kill switch).  srv_trailer_wire_records / srv_trailer_wire_frames come from the
  -- CAPTURE, on every arm: complete s2c application-data records of exactly 23 wire bytes (only the
  -- trailer has that size), and how many of them rode ALONE in a frame (its own TCP segment).  0 / 0 on
  -- base; NULL when not captured.
  srv_trailer_records INTEGER, srv_trailer_bytes INTEGER, srv_trailer_eor_writes INTEGER,
  srv_trailer_wire_records INTEGER, srv_trailer_wire_frames INTEGER,
  -- + schema v11: the SERVER route's initcwnd (segments) read back before the trial by the iw_fit arms'
  -- orchestrator step (DESIGN.md §13.48); 10 = kernel default.  NULL when the sweep has no iw_fit arm.
  server_initcwnd INTEGER CHECK (server_initcwnd IS NULL OR server_initcwnd BETWEEN 1 AND 1000),
  -- + schema v13: the COMPETING bulk flow of the bottleneck condition (DESIGN.md §13.50): bytes the competing
  -- receiver took, and the wall-clock nanoseconds between its two samples, around THIS trial.  NULL without one.
  competing_bytes INTEGER, competing_ns INTEGER,
  UNIQUE (run_id, profile_id, kex_group, cert_profile, chain_depth, recovery_arm, repetition_index)  -- recovery_arm since schema v3
);
CREATE INDEX IF NOT EXISTS idx_trials_condition ON trials (run_id, profile_id, kex_group, cert_profile, recovery_arm);
CREATE TABLE IF NOT EXISTS packets (
  packet_id INTEGER PRIMARY KEY AUTOINCREMENT,
  trial_id INTEGER NOT NULL REFERENCES trials(trial_id),
  sequence INTEGER NOT NULL, direction TEXT NOT NULL CHECK (direction IN ('c2s','s2c')),
  size_bytes INTEGER NOT NULL, timestamp_ns INTEGER NOT NULL, is_retransmit INTEGER NOT NULL CHECK (is_retransmit IN (0,1)),
  payload_len INTEGER, tcp_flags INTEGER, rel_seq INTEGER, is_out_of_order INTEGER, is_dup_ack INTEGER   -- +
);
CREATE INDEX IF NOT EXISTS idx_packets_trial ON packets (trial_id, sequence);
CREATE TABLE IF NOT EXISTS profile_verifications (      -- + one row per (run, profile block execution)
  verification_id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id INTEGER NOT NULL REFERENCES runs(run_id), profile_id TEXT NOT NULL, verified_at TEXT NOT NULL,
  configured_rtt_ms REAL NOT NULL, tolerance_ms REAL NOT NULL, ok INTEGER NOT NULL, reason TEXT,
  ping_sent INTEGER, ping_received INTEGER, ping_loss_pct REAL,
  rtt_min_ms REAL, rtt_avg_ms REAL, rtt_max_ms REAL, rtt_mdev_ms REAL, rtt_median_ms REAL, rtt_p95_ms REAL,
  rtt_quantum_ms REAL,   -- + print resolution of ping's reply lines (1.0 / 0.1 / 0.01 / 0.001 ms):
                         --   min/avg/max/mdev are 3 dp, median/p95 are order statistics of the
                         --   reply lines and only exact to this quantum (schema v2)
  loss_probe_sent INTEGER, loss_probe_received INTEGER, loss_probe_loss_pct REAL, expected_e2e_loss_pct REAL,
  netem_json TEXT NOT NULL, ping_output TEXT
);
