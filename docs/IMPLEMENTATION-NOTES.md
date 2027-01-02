
## I4 storage — implementation notes

Files: `pqbench/storage/{__init__.py,schema.sql,models.py,repository.py}`, `tests/test_storage.py` (53 tests).

No signature in DESIGN.md §9 was changed. Choices worth knowing when integrating:

- **`journal_mode=DELETE`, not WAL** (per DESIGN §9.4 and netns-netem.md §8): the sweep runs as root and
  WAL would leave root-owned `-wal`/`-shm` sidecars beside the user's `.db`. `PRAGMA foreign_keys=ON` and
  `PRAGMA journal_mode=DELETE` are applied on every connection open; `ResultRepository.pragmas()` reports them.
- **`Run`, `Trial`, `ProfileVerification` are keyword-only dataclasses** (`kw_only=True`): several `NOT NULL`
  columns follow columns with defaults, and every caller (sweep.build_trial, cli) builds them by name anyway.
  `PacketRecord` keeps the positional order of §9.3. Required fields == `NOT NULL` columns without a DB default.
- `Trial.capture_issues` / `Trial.offered_groups` are `tuple` fields stored as compact JSON lists; a NULL column
  reads back as `()`. Bool columns are stored as 0/1; `float('nan')` is stored by SQLite as NULL and reads back as `None`.
- `insert_packets(trial_id, records)` re-parents every record onto the given `trial_id` (records are built before
  the trial row exists) and writes the batch in one transaction — one bad record rolls back the whole batch.
- `fetch_metric_rows` returns `MetricRow`, a `NamedTuple` that is exactly the documented 7-tuple
  `(latency_ms, loss_pct, jitter_ms, kex_group, cert_profile, chain_depth, values)`; metric names are validated
  against `METRIC_COLUMNS` (every numeric `trials` column except `trial_id/run_id/is_warmup/success`) and
  anything else raises `ValueError`. `conditions()` covers every stored trial (warm-ups and failures too) so it
  equals the executed grid; `fetch_metric_rows` is what excludes them.
- Extras beyond the design (additive): `fetch_trial`, `has_run`, `count_packets`, `validate_metrics`,
  `schema_sql`, and schema introspection (`table_names`, `table_columns`, `table_column_types`, `index_names`,
  `index_columns`) so check-env and tests never need SQL of their own.
- Every write goes through one `_transaction()` context manager: commit on success, rollback + `StorageError`
  on any `sqlite3` error (UNIQUE / FK / CHECK violations included); the connection stays usable afterwards.

## I6 analysis — notes

### Deviations / interpretations (all additive; every DESIGN §10 name and call shape is kept)

- `ConditionKey` is declared `@dataclass(frozen=True, slots=True, eq=False)` with an explicit
  NaN-aware `__eq__`/`__hash__`: pooled aggregates use `math.nan` in the pooled network fields
  and Python 3.13+ dataclass equality compares fields one by one (`nan != nan`), so NaN keys
  would otherwise never merge in a dict.
- Figure 3 (`bytes_on_wire`) pools every network condition per (kex, cert, depth): client stream
  bytes do not depend on the emulated network. Figure 4 (`packet_count_distribution`) pools RTT
  and jitter but is restricted to `loss_pct` (keyword, default 0.0) because at a post-qdisc tap a
  retransmission of a netem-dropped segment is counted as a fresh data segment. In both CSVs the
  pooled key columns (`latency_ms`, `jitter_ms`, and `loss_pct` for fig3) are blank; `n` counts
  the pooled trials.
- Optional keyword-only parameters added with defaults: `handshake_time_vs_latency(..., jitter_ms=None)`,
  `handshake_time_vs_loss(..., jitter_ms=None)` (default = smallest jitter present) and
  `packet_count_distribution(..., loss_pct=0.0)`. Figure 2 draws a chain-depth x RTT panel grid.
- Extra public helpers in `queries.py`: `MetricSamples` (raw per-condition samples, `pooled()`),
  `ConditionQueries.metric_samples / bytes_total_samples / packet_count_samples`, `histogram`,
  `adapt_row`, `unit_for`, `MetricTable.distinct`. Any `*_ns` column (not only the three in
  `NS_TO_MS_METRICS`) is converted to float ms and renamed `*_ms`.
- `ConditionQueries.__init__` accepts anything satisfying the `MetricRowSource` Protocol
  (`fetch_metric_rows`, `conditions`); `ResultRepository` is imported under `TYPE_CHECKING` only,
  so `pqbench.analysis` never imports storage or SQL at runtime. No custom exception classes:
  bad field / metric / direction names raise `ValueError` (repository allow-list errors propagate).
- Log y on figures 1, 2 and 5 falls back to linear if any plotted value is <= 0. Every figure
  carries a 6 pt footnote stating the percentile method (numpy `linear`, Hyndman-Fan type 7).
  `Figure(layout="constrained")` is used (same engine as `constrained_layout=True`).
- Tests: deterministic hand-computed assertions run against an in-memory `StandInRepository`
  that mirrors the `fetch_metric_rows` 7-tuple contract; `TestRealStorage` additionally builds a
  SQLite DB through the real `ResultRepository` and renders the shared `synthetic_populated_db`
  conftest fixture (both passed once I4/I7 landed; they skip, not fail, if storage is absent).

## I3 — packet capture and pcap analysis (`pqbench/capture.py`, `tests/test_capture.py`, `tests/pcap_synth.py`)

Implemented per DESIGN.md §7. Notes for integrators:

- `PacketCapture.start()` raises `CaptureError` when tcpdump exits before `stop()` is called, even if the
  `listening on` line was printed. With `pqbench.commands.FakeRunner` this means a tcpdump expectation MUST use
  `FakeResponse(stderr_lines=(...), exit_after_s=None)`; the default `exit_after_s=0.0` makes the fake exit
  immediately and `start()` reports "tcpdump exited early". `stop()` on a capture whose `start()` failed returns
  the cached `CaptureProcessStats` (counts `None`) and sends nothing further.
- `PacketCapture.pid` (extra read-only property) exposes the tcpdump PID for the runner's kill-order bookkeeping.
- `CaptureSummary.to_row_dict()` returns exactly the capture-derived `trials` columns of §9.2, keyed by column
  name: `anomalies` is emitted as `capture_issues` and `capture_ok` is included; `packets`, `first_ts_ns`,
  `last_ts_ns` and `truncated_tail` have no `trials` column and are left out (so `**row` cannot collide).
- `MSS_MISMATCH` is raised when EITHER the client SYN's or the server SYN/ACK's MSS option differs from
  `mtu - 40` (DESIGN §7 mentions only `syn_mss`; the SYN/ACK check catches a wrong MTU on the server veth).
  `syn_mss` itself still holds the client SYN's value only.
- `CAP_EMPTY` (no in-flow frames) suppresses the per-flow checks (`CAP_NO_SYN*`, `TLS_*`, `MSS_*`, `MTU_*`,
  `NO_CLOSE`, `HRR`); file-level codes (`CAP_TRUNCATED`, `CAP_FOREIGN_FRAMES`, `ARP_SEEN`, `ICMP_SEEN`,
  `IP_FRAGMENTS`) are still reported. `TLS_PARSE_FAIL` on the server side fires only when the s2c stream has
  >= 5 bytes and its first record is not a complete ServerHello (a server that never answered is a trial
  failure, not a capture failure). `TLS_STREAM_GAP` fires for a hole in either direction anywhere in the stream.
- `foreign_frames` = in-file frames that are neither in-flow TCP nor ARP/ICMP (TCP of another 4-tuple, IPv6,
  UDP, undecodable). ARP and ICMP frames are NOT foreign: they get their own non-CAP codes so `capture_ok`
  stays true.
- `PcapFrameReader` raises `CaptureFormatError` for an unsupported link type as well (header property), in
  addition to truncated header / pcapng / unknown magic; missing file -> `CaptureFormatError("cannot open ...")`.
- `capture.py` no longer imports anything from `subprocess` (see "Fixes (capture)" below): `_wait` uses the
  same broad catch as `runner._wait` until `commands.py` re-exports `ProcessTimeout`. No process is spawned
  outside the injected runner.
- `tests/pcap_synth.HandshakeFixture` is a frozen dataclass; it writes frames in TIMESTAMP order (stable sort),
  as tcpdump does, so client ACKs delayed by netem appear after the server segments they acknowledge. Extra
  knobs beyond the prototype: `syn_mss`, `synack_mss`, `server_gso`, `drop_syn`, `foreign_rst`,
  `arp_frames`, `icmp_frames`, `extra_packets`; helpers `write_empty_pcap`, `truncate_file`,
  `truncate_frames(path, caplen)` (scapy's `snaplen=` does not truncate record data), `oversized_data_frame`.
  I5's runner tests may import any of these.
- Reference numbers for the default fixture (hybrid, 6000 B encrypted flight, RTT 20 ms): 21 frames (11 c2s /
  10 s2c), data 3/6, `max_packet_size` 1514, CH record 1400 B, server flight 7226 B payload / 7556 B wire,
  `direction_changes` 3, `syn_to_synack_ns` 10.05 ms (post-qdisc tap: RTT/2 + processing).

### Deviations
- None from the DESIGN signatures. Additive only: `PacketCapture.pid`, the SYN/ACK half of `MSS_MISMATCH`,
  `CaptureFormatError` for unsupported link types, and the extra fixture knobs listed above.

## I1 rust core — notes (`pqbench-core/**`)

Files: `Cargo.toml`, `build.rs`, `src/{main,config,transport,counting,tcpinfo,result,error,certs}.rs`,
`src/handshake/{mod,client,server}.rs`, `tests/loopback.rs`, `README-BUILD.md`. Verified on this machine:
`cargo build --release` (zero warnings), `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`,
`cargo test --release` (27 unit + 7 integration tests, all green). `list-groups` reports all seven
`ALL_KX_GROUPS` entries and `classical`/`hybrid`/`pq_only` all `available:true`; `gen-certs` generated both
`ecdsa_p256` and `mldsa44` for depths 1,2,3 (ML-DSA-44 leaf 4059 B DER, ECDSA leaf 464 B).

Integration points worth knowing:

- Server `bytes_client_to_server` / `post_handshake_bytes_read`: the client sends its close_notify
  right after its Finished in a separate segment. When both segments are already in the server's
  receive buffer, the single `read()` that completes the server handshake also consumes the 24-byte
  alert record. `handshake::coalesced_close_notify_bytes` detects this (`process_new_packets` is
  idempotent there and `peer_has_closed()` tells) and moves exactly 24 bytes from the handshake count to
  `post_handshake_bytes_read`, so `client.bytes_client_to_server == server.bytes_client_to_server` holds
  on both sides (asserted in `tests/loopback.rs`). Without this the server would over-count by 24 B in
  roughly half of loopback trials. `server_flight_bytes` / `client_hello_bytes` are unaffected.
- On a FAILED handshake both roles keep the partial counters (`bytes_*`, `client_hello_bytes`) in the
  JSON and perform a bounded (500 ms) graceful close (`handshake::abort_close`) so the peer sees the
  TLS alert instead of a TCP reset; unreached timing fields stay `null` as §2.5 requires.
- `gen-certs` manifest: additive keys `leaf_sans` (top level) and `regenerated: bool` per depth entry
  (false when an existing complete directory was reused without `--force`). `--force` regenerates keys,
  so `chain_der_bytes` may differ by a few bytes between runs (DER integer encoding of ECDSA signatures);
  with fixed serials, validity and SANs everything else is byte-stable.
- Serial numbers are fixed per (profile, depth, index) so certificate DER sizes are stable across
  regenerations; leaf SANs are `pqbench.local`, `10.0.0.2`, `127.0.0.1`.
- `gen-certs` failure output: on an I/O or argument error stdout still carries exactly one JSON line
  (`{"schema_version":1,"error":{kind,message},"profiles":{}}`) with exit 2; an `ecdsa_p256` generation
  failure exits 1. An unavailable `mldsa44` is data (`available:false` + reason), exit 0.
- Extra public helpers beyond DESIGN §3 (all additive, nothing renamed): `error::exit_code_for_kind`,
  `PqbenchError::from_io`, `TrialResult::exit_code`, `result::{unix_now_ns, ns, SCHEMA_VERSION,
  RUSTLS_VERSION, PROVIDER_VERSION, RCGEN_VERSION}`, `config::group_name`,
  `ByteCounters::{first_read_at, first_write_at}`, `handshake::{HandshakeIo, drive_handshake,
  drain_until_closed, flush_pending, abort_close, record_negotiation, offered_groups, remaining_budget,
  CLOSE_BOUND, TLS13_ALERT_RECORD_BYTES}`, `ClientHandshaker::server_name`, `certs::{format_utc,
  LEAF_SANS, DEFAULT_DEPTHS, MAX_DEPTH}`.
- Measured over 127.0.0.1 (ecdsa_p256 depth1): classical ClientHello ≈ 200–260 B, hybrid ≈ 1400–1470 B,
  pq_only between the two; ML-DSA-44 depth-1 server flight > 4 KB. `tests/loopback.rs` asserts hybrid CH
  > classical CH + 1000 and that the CH size is constant within a kex config across cert profiles.

### Deviations
- None from the DESIGN §2/§3 names, CLI flags, JSON keys or exit codes. Behavioural refinement only: the
  server-side coalesced close_notify correction described above (keeps the cross-role byte identity that
  DESIGN §12.1 asks the tests to assert).

## I2 — namespaces and profiles (`pqbench/commands.py`, `pqbench/profiles.py`, `pqbench/netns.py`, `tests/test_{commands,profiles,netns}.py`)

Implemented per DESIGN.md §4, §5, §6 and netns-netem.md §1–§5, §9. 164 tests (37 commands / 40 profiles / 87 netns), all
root-free through `FakeRunner`; the whole repo suite is 401 passed with my modules imported by runner/sweep/cli/capture/environment.
Every name and call shape in DESIGN §4–§6 exists verbatim. Integration notes:

- **`FakeProcess.wait()` never blocks on a never-exiting process** (`exit_after_s=None`, no signal yet): it raises
  `subprocess.TimeoutExpired` immediately instead of sleeping for `timeout`, so runner/capture tests stay fast. A positive
  `exit_after_s` does sleep up to `timeout`. Any signal makes the process exit with `-signal`, unless the response gave a
  non-zero `returncode` or the additive `FakeResponse.signal_returncode`.
- **`SubprocessRunner` never lets an `OSError` escape for a missing/non-executable binary**: `run()` returns rc 127/126 with
  the OS error text on stderr (or `CommandError` when `check=True`); `popen()` raises `CommandError` with the same codes. One
  failure path for callers.
- `NetemCommands.netem_args()` carries the half-delay comment block (RTT-doubling trap); netem delay/jitter are emitted as
  `f"{round(ms*1000)}us"` with the explicit unit (bare tc numbers are nanoseconds). `latency_ms=50` → `delay 25000us` on
  BOTH ends; `loss random 1%` on both; zero profile → `limit 1000` only; jitter>0 → `rate 1gbit` reorder guard.
- `NamespaceManager.__enter__` order (exact argv asserted in `test_enter_exit_issues_exact_argv_sequence`): cleanup ×4 →
  netns add ×2 → veth add (peer-netns form) → `link set mtu 1500` BOTH ends → ipv6 off ×2 → lo up ×2 → addr add ×2 →
  veth up ×2 → `ethtool -K … tso off gso off gro off tx off` ×2 → `ethtool -k` ×2 → neigh replace ×2 → `ip -j link show`
  ×2. Any failure mid-setup runs the 4 cleanup commands and re-raises (asserted with rc=2 on `addr add`).
- `NetemController.__enter__` additionally calls `remove()` if the install or `verify()` fails halfway (DESIGN only lists
  replace+verify), so a half-installed netem never survives an exception. `remove()` tolerates `handle of zero` and also
  `Cannot open network namespace` / `Cannot find device` (namespace already torn down by an outer `NamespaceManager`).
  `verify()` also checks jitter and the 1gbit guard rate. `Specified qdisc kind is unknown` → `NetnsError` with a SPEC §1.1 hint.
- `RttVerifier`: STATS_RE/RTT_RE verbatim from netns-netem.md §4; per-reply `time=X ms` lines give median/p95 (linear
  percentile, no numpy needed); output without reply lines (e.g. `-q`) falls back to avg/max with a warning. `verify()` never
  raises for a tolerance miss; `RttVerdict.reason` is filled on success too.

### Deviations (all additive or cosmetic; no DESIGN name or signature changed)
- `FakeProcess.stderr` for an EMPTY `stderr_lines` is `""` rather than DESIGN's literal `"\n".join(())+"\n" == "\n"`;
  identical for any non-empty tuple.
- `NamespaceManager.snapshot_tcp_sysctls()` issues one `sysctl -n <key>` per key (20 calls) instead of one multi-key call,
  so a key absent on this kernel cannot shift the remaining values; still best effort, `{}` on total failure.
- Extras: `FakeResponse.signal_returncode`; `FakeProcess.stdin`; `RecordingRunner.inner/run_calls/popen_calls`;
  `profiles.SUPPORTED_MTU`, `profiles.VALID_CHAIN_DEPTHS`; `TrialConfig.__post_init__` validates depth ∈ {1,2,3},
  repetition_index ≥ 0 and coerces enum strings; `NamespaceManager.prefix_len/disable_offloads/require_root` attributes;
  `NetemController.netem_args` property; `RttVerifier.parse()` classmethod and `RttVerifier.MIN_REPLIES`;
  module constants `netns.TCP_SYSCTL_KEYS`, `netns.REQUIRED_OFF_FEATURES`, `netns.OFFLOAD_LINE_RE`.
- Observed while running the full suite (not mine, not touched): `tests/test_runner.py::test_capture_path_merges_pcap_and_runner_anomalies`
  (I5) fails with `emulation:HANDSHAKE_FASTER_THAN_RTT` — the fake core's loopback handshake is faster than 0.9 × the
  `configured_rtt_ms=50.0` the test passes in.

## I7 cli-docs — implementation notes

Files: `pqbench/__init__.py` (exact §9.1 text), `pqbench/__main__.py`, `pqbench/cli.py`, `tests/__init__.py`,
`tests/conftest.py`, `tests/test_cli.py`, `pyproject.toml`, `sweep.yaml`, `configs/sweeps/sweep-smoke.yaml`, `README.md`,
`Makefile`, `docs/DEPENDENCIES.md`, `fixtures/.gitkeep`. Installed editable into `.venv`
(`pip install -e '.[test]'`); `pqbench --help` and `python -m pqbench --help` both work.

- `cli.py` imports only the stdlib and `pqbench` (`__init__`) at module level; every sibling is imported
  inside the subcommand function (`_import` → `CliError` exit 2 with the import error), so `--help` and
  argument parsing survive a broken sibling. No `subprocess`: commands go through `SubprocessRunner`.
- `check-env` non-root report: kernel config from `/proc/config.gz` (`NET_SCH_NETEM/TBF/PRIO`, `NET_NS`,
  `VETH`, `=y|m`), `sch_netem.ko` under `/lib/modules/$(uname -r)/kernel/net/sched/` (+ `/proc/modules`),
  tools (`ip tc tcpdump ethtool ping` FAIL if missing; `cargo cc cmake pkg-config git` WARN; cargo also
  looked up in `~/.cargo/bin`), venv deps, `pqbench-core list-groups` (every group + the three configs +
  cert-profile probe), `fixtures/certs/manifest.json`, one loopback handshake per available (kex, cert)
  via `TrialRunner(LoopbackEnvironment)` labelled "functional check, not a benchmark", then the exact
  `sudo tc … netem delay 10ms && … del` gate and `sudo <venv python> -m pqbench check-env --full`.
  Exit 0 iff nothing checked FAILed (SKIP/WARN do not fail). As root with `--full`: the gate through
  `tc`, then netns-netem.md §11 through the real `NamespaceManager`/`NetemController`/`RttVerifier`/
  `PacketCapture`/`PcapAnalyzer` with throwaway names (`pqb_st_c`/`pqb_st_s`, `stc`/`sts`, 10.99.0.0/24):
  baseline RTT, 50 ms RTT verify, 20 % loss → netem drops > 0, noqueue after removal (`assert_clean`),
  tcpdump readiness + max frame ≤ 1514 via a real hybrid handshake in the namespaces (fallback: 1 MiB
  bulk TCP transfer when the binary/certs are absent). Everything is injectable (`runner`, `which`,
  `proc_root`, `modules_root`, `euid`, …) so the report is unit-tested deterministically.
- `sweep` flow as in §11: load → `EnvironmentCapture` → availability = list-groups `configs` ∩ manifest
  `profiles[*].available` (drops logged, written to `runs.notes` and `runs.cert_profiles_json`) →
  `SweepPlanner.plan(seed)` → estimate (calibration lookup order: `--calibration`, `<db>.calibration.json`,
  `<repo>/calibration.json`) → `--dry-run` prints plan size, first 10 trials, estimate → else re-exec →
  `create_run` / resume checks → `SweepExecutor.execute` → RTT table + failure summary → chown. `smoke`
  = the same with `configs/sweeps/sweep-smoke.yaml`, then `Plotter.render_all` (fig1 must exist) and a
  `<db>.calibration.json` + `<repo>/calibration.json` derived from the run (median of
  `wall_clock_ns - total_ns` on loss-free trials, per-cell median flight bytes / data frames).
- Re-exec command: `sudo env PYTHONUNBUFFERED=1 <sys.executable> -m pqbench <argv…> --invoker-uid U
  --invoker-gid G --repo-root R --git-commit SHA --invoked-via-sudo`; every path absolute, the plan seed
  pinned (`--seed`), output dirs created by the user first. Without a TTY: prints the command, exit 3.
- `conftest.py` fixtures exactly as §12: `repo_root`, `tmp_db` (schema initialised), `fake_runner`,
  `default_profile`, `smoke_config`, `fake_core_path`, `core_binary_or_skip`, `certs_or_skip`,
  `synthetic_populated_db` (3 profiles × 2 kex × 1 cert × 12 reps, 2 warm-ups + 1 failure per cell,
  packets rows on the first trial, built only through `ResultRepository`).
- Tests (`tests/test_cli.py`): every subcommand `--help` → 0; `python -m pqbench --help` → 0; dry-run of
  `configs/sweeps/sweep-smoke.yaml` = 30 trials and of `sweep.yaml` = 15000; non-root `check-env` deterministic with
  injected /proc, /lib/modules, tools and euid, plus the real machine; ownership precedence; sudo command
  shape and no-TTY exit 3; the root branch of `sweep`/`smoke` (euid faked, `SweepExecutor` stubbed):
  run row contents, chown of db/pcaps/figures, `--resume` (explicit id, bare = latest unfinished, seed
  and YAML mismatch → 2), figures rendered from the smoke path.

### Deviations
- `reexec_with_sudo` returns `int` rather than `NoReturn`: the design itself requires "return exit 3
  instead of exec'ing" without a TTY, and tests inject `isatty`/`execvp`/`stderr` (keyword-only extras).
- `sweep --resume [RUN_ID]`: RUN_ID optional (bare `--resume` = most recent run whose status is not
  `finished`), reconciling SPEC §5 `[--resume]` with DESIGN §11 `--resume RUN_ID`.
- Additive options beyond §11: `--calibration PATH`, `check-env --no-loopback`, `generate-certs
  --profiles/--depths/--force`, `build-core --debug`, `-v/-vv`; `list-runs [--db]` as listed in §11.
- The escalation command is the DESIGN §11/§13.9 form `sudo env PYTHONUNBUFFERED=1 <python> -m pqbench …`
  (the role brief's shorter `sudo <python> -m pqbench …` lacks the unbuffered-output guard).
- `check-env --full` as non-root reports `root checks` as FAIL (exit 1) with the hint, since the
  requested check could not run; plain `check-env` reports SKIP (exit 0). The §11 loss step applies 20 %
  per direction (the real `NetemController` semantics) rather than §11's client→server-only variant.
- CLI exit codes: 0 ok, 1 failure/aborted sweep (also any `PqbenchError` from a sibling), 2 usage or
  configuration (`CliError`), 3 sudo needs a TTY, 130 on Ctrl-C.
- Not changed (not owned): `.gitignore` does not list `fixtures/certs/`, `runs/` or `calibration.json`,
  although DESIGN §1 calls them gitignored — generated certificates currently show up as untracked.

## I5 runner / sweep / environment — implementation notes

Files: `pqbench/runner.py`, `pqbench/sweep.py`, `pqbench/environment.py`, `tests/fake_core.py`,
`tests/test_runner.py`, `tests/test_sweep.py`, `tests/test_environment.py`.

Every DESIGN.md §8 name and call shape is implemented as written. Notes for integrators:

- **`TrialRunner.run` never raises and never hangs.** Every wait has a deadline (READY: `min(5, timeout_s)` polled
  via a stderr reader thread + `Event.wait`, no fixed sleeps; client: `runner.run(timeout=timeout_s)`; server exit:
  `min(5, timeout_s)`), and `finally` kills whatever is still alive in the order client -> tcpdump -> server
  (SIGTERM, 2 s, SIGKILL). `os.killpg` is used only for real `subprocess.Popen` handles that lead their own session;
  fake handles get `send_signal` on the handle itself. Runner-level `error_kind`s beyond the Rust set: `server_not_ready`,
  `server_exit`, `server_timeout`, `client_exit`, `core_output` (unparsable stdout), `runner_error` (unexpected exception),
  `emulation:<CODE>` (an emulation anomaly vetoed an otherwise successful trial), `unknown`. Exit 2 from either binary
  maps to `error_kind="config"` (SweepExecutor aborts after 3 in a row). Capture problems never fail the handshake
  measurement: `CAP_START_FAILED` / `CAP_STOP_FAILED` / `CAP_ANALYZE_FAILED` are recorded as anomalies and the trial
  continues without a pcap (`capture=None`, `capture_ok=0` in the row).
- `CoreResult` has an extra `peer_port` property next to `local_port`; `TrialRunner` exposes `timeout_s`,
  `ready_timeout_s` and `pcap_path(trial_index)`; `EMULATION_ANOMALY_CODES` is exported. `LoopbackEnvironment` +
  `interpreter=(sys.executable,)` runs `tests/fake_core.py` with no `ip netns exec` prefix (the empty tuple prefix is the
  "namespaces disabled" switch DESIGN asks for).
- `tests/fake_core.py` speaks the exact §2 CLI (`server`, `client`, `list-groups`), does a real length-prefixed
  exchange over TCP (so bytes/timings/`tcp_info` are genuine) and honours `FAKE_CORE_MODE` (or the per-role
  `FAKE_CORE_SERVER_MODE` / `FAKE_CORE_CLIENT_MODE`): `ok | hang_ready | hang_client | crash | bad_json | exit2 |
  slow_server | wrong_group`; `list-groups` honours `FAKE_CORE_UNAVAILABLE_KEX=pq_only,...` and `FAKE_CORE_MLDSA=0`.
- **Executor bookkeeping**: the capture-failure abort fraction (default 5 %) is judged over the whole run once at
  least `MIN_TRIALS_FOR_CAPTURE_FRACTION = 20` captured trials exist (per-block judging would reset the counter each
  profile). `RttVerificationError` / `NotRootError` raised by the verifier (ping exit 2, timeout, not root) surface
  as `SweepAborted("RTT_VERIFICATION_ERROR ...")` so the run is still marked `aborted`. Any other exception (incl.
  `KeyboardInterrupt`) also marks the run `aborted` (notes get `aborted: <reason>`) after netem/namespace teardown and
  then propagates. `SweepAborted` carries `.reason` and `.result` (the `SweepResult` up to the abort). The failing
  RTT verdict IS stored in `profile_verifications` before the abort.
- `SweepConfig` extras: `to_dict()`, `from_json()`, `profiles()` skips jitter > latency combinations with a warning;
  `rtt_tolerance` accepts a `{abs_ms, rel}` mapping in YAML. `SweepPlanner` extras: `.kex_configs`, `.cert_profiles`,
  `.dropped_kex`, `.dropped_certs`, `dropped_note()` (one line for `runs.notes`), `trial_seconds()` and
  `DEFAULT_CELL_PROFILES` are module-level for the CLI's estimate printing. `build_profile_verification` is the
  pure sibling of `build_trial`.
- Duration model: the uncalibrated default grid estimates to ~2.8 h (fixed 1.67 h dominates); the smoke grid ~27 s.
  `load_calibration(<db>.calibration.json)` is implemented; writing that file after the smoke run is left to the CLI.
- `EnvironmentCapture.capture()` never raises; `ac_power` is `"unknown"` on WSL2 (no `/sys/class/power_supply`
  entries), `initcwnd` is the largest `initcwnd N` in `ip route show` (default 10), `git_commit` runs
  `git -c safe.directory=<repo> -C <repo> rev-parse HEAD` (+`-dirty`), `"uncommitted"` when git cannot answer.

### Deviations
- None from the DESIGN signatures. Additive only: the extra properties/exports listed above, the run-wide (not
  per-block) capture-failure fraction, and `SweepAborted.result`.
- Tests: `test_runner.py` runs the real `SubprocessRunner` against `tests/fake_core.py` over 127.0.0.1 (no root);
  `test_sweep.py` drives `SweepExecutor` over a real SQLite `ResultRepository` with fake factories, and once over the
  real `NamespaceManager`/`NetemController`/`RttVerifier` on a `FakeRunner` scripted with I2's canned outputs
  (imported from `tests/test_netns.py`). The real-binary loopback trial skips until `pqbench-core` is built and
  `fixtures/certs/manifest.json` exists.

## Integration

Integrator pass over the seven implementations (2026-09-19). Starting state: `.venv/bin/pytest tests/`
-> 452 passed; `cargo build --release` / `cargo test --release` (27 unit + 7 loopback) / `cargo clippy
--all-targets -- -D warnings` / `cargo fmt --check` all clean. No cross-module import, signature,
dataclass-field or row-shape mismatch was found: every caller of a sibling module uses the DESIGN.md
names verbatim (checked sweep -> storage/runner/netns, cli -> every sibling, analysis -> storage's
`MetricRow` 7-tuple). Changes made, all additive or test-only:

- `.gitignore` (not owned by any implementer; DESIGN §1 "exists; keep"): added `fixtures/certs/`,
  `runs/`, `calibration.json`, `*.calibration.json` so the runtime-generated certificates and pcap /
  calibration outputs are ignored as DESIGN §1 requires (the 24 generated PEM files were untracked).
- `docs/LIST-GROUPS.json`: the `pqbench-core list-groups` output of the built binary (pretty-printed,
  same JSON): 7 groups; `classical`/`hybrid`/`pq_only` all `available: true`; `ecdsa_p256` and
  `mldsa44` cert profiles both available (rustls 0.23.45, aws-lc-rs 1.18.1).
- `pqbench/sweep.py`: `DEFAULT_CELL_PROFILES` is now a `Final[Mapping]` wrapping a
  `types.MappingProxyType` (was a plain module-level `dict` typed as `Mapping`) — the one module-level
  mutable object the forbidden-pattern grep found. Same keys/values, read-only at runtime.
- `pqbench/cli.py` (`check-env --full` fallback self-test, root-only path): removed the fixed
  `time.sleep(0.3)` readiness wait before the bulk-transfer client; the throwaway client now retries
  `connect()` until a 10 s deadline. The trailing `time.sleep(0.3)` before stopping tcpdump was removed
  too because `PacketCapture.stop()` already applies its drain grace (`stop_grace_s`). The remaining
  `time.sleep` calls in the package are `capture.PacketCapture.stop()` (the DESIGN §7 drain grace, not a
  readiness wait) and `commands.FakeProcess.wait()` (simulated process lifetime in the test fake).
- Test-time stand-ins replaced by the real modules now that every sibling exists:
  `tests/test_analysis.py` (`pytest.importorskip` on storage and the `pytest.skip`-on-exception guards
  around `create_run`/`insert_trial`/`synthetic_populated_db` are hard imports/assertions now),
  `tests/test_capture.py` (5x `importorskip("pqbench.commands")` -> `importlib.import_module`),
  `tests/test_cli.py` (`_skip_unless_importable` no longer skips; an import error is a failure),
  `tests/test_runner.py` (its local shadow copies of the conftest fixtures `repo_root`,
  `fake_core_path`, `core_binary_or_skip`, `certs_or_skip` were deleted; the DESIGN §12 conftest ones
  are used). `StandInRepository` in test_analysis stays: it is a deterministic dataset source for the
  hand-computed percentile assertions, and the same tests also run against the real `ResultRepository`.
- New `tests/test_integration_loopback.py` (4 tests, auto-skip via `core_binary_or_skip` /
  `certs_or_skip`; verified to skip with the binary moved away): drives the REAL `pqbench-core` through
  `TrialRunner(SubprocessRunner(), LoopbackEnvironment(), ...)` with capture disabled on 127.0.0.1 for
  every kex config `list-groups` reports available and asserts a successful `TrialOutcome` with every
  timing (`tcp_connect_ns`, `handshake_ns`, `total_ns`, timestamps) and byte field
  (`bytes_*`, `client_hello_bytes`, `server_flight_bytes`, `peer_cert_chain_bytes`) populated and
  identical on both roles; plus mldsa44 vs ecdsa flight size, chain depth 1<2<3 monotonic flight, and
  a wrong-CA trial surfacing as `success=False, error_kind="tls"` without raising.
- Forbidden-pattern grep results: no SQL keywords outside `pqbench/storage/repository.py`; no `mean`
  anywhere under `pqbench/analysis/`; `sudo` appears only in `cli.py` (re-exec + printed hints) and in
  three docstrings/messages; no `print(` outside `cli.py`; `subprocess` imported only in `commands.py`
  (plus the `TimeoutExpired` type in `capture.py`, as documented by I3); public functions spot-checked
  in runner/sweep/cli/storage are fully annotated.

### Deviations
- None from DESIGN.md. Where the design is silent (module-level mapping immutability, self-test
  readiness polling) the simpler option above was taken.

### Not verifiable here
- Root-only paths (`check-env --full`, real `sweep`/`smoke` with netns/tc/tcpdump) still need the user:
  `sudo /home/heliosfr/pqbench/.venv/bin/python -m pqbench check-env --full`, then `pqbench smoke`.

## Orchestrator fix: aws-lc one-time RNG seeding excluded from handshake_ns

Observed on loopback (2026-09-20): every configuration showed a constant `handshake_ns` of
~17 ms regardless of key exchange or certificate profile, where sub-millisecond was expected.
Server-side timestamps located the gap between `first_read_ns` (ClientHello read) and
`first_write_ns` (first flight written): ~16.5 ms of processing.

Root cause, confirmed with a standalone probe against aws-lc-rs 1.18.1: the FIRST
`SecureRandom::fill()` in a process takes ~16.5 ms (lazy RNG seeding incl. jitter-entropy
self-test); subsequent calls take ~2 µs. Each trial spawns a fresh `pqbench-core server`, whose
first RNG use is generating its key share while processing the ClientHello — i.e. inside the
timed window. The client paid the same cost in `ClientConnection::new`, before `connect()`, so
its own numbers were not contaminated, but the server-side delay is on the client's critical
path and inflated every measured handshake by ~16 ms.

Fix: `handshake::warm_up_crypto(provider)` fills 32 random bytes and runs `start()` on every
configured kx group; the server calls it after `build_server_config` and BEFORE printing READY,
the client after `build_client_config` and before `connect()`. No JSON schema change.

Verification: `cargo build --release` / `cargo clippy --all-targets -- -D warnings` /
`cargo fmt --check` clean; `cargo test --release` 27 unit + 7 loopback passed. Loopback medians
after the fix (5 reps each): ecdsa_p256/depth1 classical 0.384 ms, hybrid 0.462 ms, pq_only
0.406 ms; mldsa44/depth3 classical 0.480 ms, hybrid 0.550 ms, pq_only 0.473 ms (previously
~17 ms for all six).

## Fixes (netns)

Review-fix pass over `pqbench/netns.py` / `tests/test_netns.py` (2026-09-20). Two confirmed findings applied; no
DESIGN.md name, signature or argv changed (`SETUP_ARGV` in the tests is byte-identical, so `test_sweep.py`'s import
of the I2 canned sequences is unaffected).

- **`NetemController.__exit__` no longer masks a propagating exception** (finding 1). Before: `try: remove()
  finally: assert_clean()` — a tc failure or a LEAKED verdict during teardown replaced the exception already leaving
  the with-block (e.g. `SweepAborted`, `KeyboardInterrupt`), so sweep error handling and diagnostics saw the wrong
  error. Now the whole teardown is wrapped like `NamespaceManager.__exit__`: the inner `try/finally` still guarantees
  `assert_clean()` runs even when `remove()` fails; if a body exception exists, the cleanup error is logged at ERROR
  (`netem teardown failed while handling <exc>: ...`) and the body exception propagates; with no body exception the
  cleanup error propagates as before (`test_netem_leak_after_removal_raises` unchanged). When both `remove()` and
  `assert_clean()` fail, the LEAKED error is raised with the removal error chained as `__context__`.
- **`NetemController.remove()` now attempts BOTH ends before re-raising** (small additive change needed so the
  "leak check still runs after DEL_C fails" property is meaningful): a failure deleting veth-c's qdisc no longer skips
  the veth-s delete; the first `NetnsError` is re-raised after both attempts (each per-end failure is logged at
  WARNING). Tolerances (`handle of zero`, vanished namespace, missing device) are unchanged.
- **IPv6-disable tolerance narrowed** (finding 2). `_setup` tolerated the bare `No such file or directory` on the
  `sysctl -w net.ipv6...` step, which also matched a missing `sysctl` binary (`exec of "sysctl" failed: ...`) and a
  vanished namespace (`Cannot open network namespace ...`) — IPv6 then silently stayed enabled and DAD/MLD/RS frames
  polluted the netem `packets` deltas (netns-netem.md §3.7 assumes TCP-only deltas). New `_disable_ipv6(ns)` helper
  mirrors `_offloads_off`: `Operation not permitted` → `NotRootError`; stderr containing the new constant
  `_IPV6_ABSENT = "cannot stat /proc/sys/net/ipv6"` (kernel without IPv6) → tolerated with an INFO log; then
  `_looks_like_missing_tool(stderr, "sysctl")` → `NetnsError` naming `procps` and the reason; anything else →
  `NetnsError`. The IPv6-absent test deliberately runs BEFORE the missing-tool test because the cannot-stat message
  also satisfies `_looks_like_missing_tool`'s generic `(tool in text and "no such file or directory" in text)` clause.
  A vanished namespace needs no special case: it now surfaces as a plain `NetnsError` from this step.
- Tests added (7; module now 94 passed): `test_missing_sysctl_binary_is_a_loud_error_and_tears_down`,
  `test_vanished_namespace_during_ipv6_sysctl_is_not_tolerated`, `test_ipv6_sysctl_not_permitted_maps_to_not_root_error`,
  `test_netem_exit_leak_while_body_raises_keeps_the_body_exception` (caplog: exactly one ERROR record, calls still end
  `DEL_C, DEL_S, SHOW_C, SHOW_S`), `test_netem_exit_remove_failure_while_body_raises_keeps_the_body_exception`
  (DEL_C rc=2 untolerated; same assertions), `test_netem_exit_remove_failure_without_body_exception_propagates`,
  `test_netem_exit_leak_error_wins_over_remove_error_and_chains_it`. `test_ipv6_sysctl_missing_is_tolerated` passes
  unchanged.
- Rejected: none. The reviewer's original "prefer assert_clean's error only when remove() succeeded" clause was
  dropped per the verifier (self-contradictory); the verifier-corrected behaviour above is what was implemented.
- Observed while running the whole suite (not mine, not touched): `tests/test_analysis.py::TestPlotter::*` fail with
  `NameError: name '_resolve_loss' is not defined` at `pqbench/analysis/plots.py:269` — an in-progress edit in the
  analysis area; every other module passes.

## Fixes (analysis)

Review fixes applied to `pqbench/analysis/plots.py`, `pqbench/analysis/queries.py` and
`tests/test_analysis.py` (2026-09-20). `.venv/bin/pytest -q tests/test_analysis.py` -> 57 passed
(was 45); `tests/test_cli.py` unchanged and green. Nothing in Rust or in any other Python area was touched.

1. **Unmatched loss selector produced silent empty figures.** `handshake_time_vs_latency(...,
   loss_pct: float | None = None)` (DESIGN §10.2 had `float = 0.0`): `None` resolves through
   `_resolve_loss` to 0 % when the run has a lossless cell, else to the smallest loss present, so the
   core comparison figure is never empty for a grid without loss 0; an explicit `loss_pct` never falls
   back (`test_fig1_loss_selector` keeps `loss_pct=7.0 -> 0 rows`). The resolved value flows into the
   title and CSV as before. `packet_count_distribution(..., loss_pct: float | None = None)`: `None` is
   0 % and deliberately does NOT fall back (post-qdisc tap: a retransmission of a netem-dropped segment
   counts as a fresh data segment); its empty annotation now reads `no trials at 0% per-direction loss
   in run N (fig4 requires a lossless cell)`, an explicit non-zero loss is honoured with a retransmission
   caveat appended to the suptitle, and a run with no capture data at all says
   `no packet-capture data for run N (...)`. Empty fig1/fig2/fig3/fig5 annotations name the run (and,
   for fig1/fig2, the selected loss / jitter / RTT) instead of "no data for this run".
   `Plotter._write` logs `LOG.warning("<figure> has no data rows ...")` on the new module logger
   `pqbench.analysis.plots` whenever a figure finishes with zero CSV rows. `render_all(run_id, *,
   loss_pct=None, jitter_ms=None)` gained keyword-only selectors (threaded to fig1/fig4 and fig1/fig2)
   so the CLI can expose `--loss` / `--jitter` later; `run_analysis` in `cli.py` (not my area) still calls
   `render_all(run_id)` and could additionally return non-zero when `outputs[0].rows == 0`.
2. **Fig4 x labels overlapped between adjacent panels.** Per-panel label shortened to
   `data-bearing TCP segments (c2s + s2c)` (`SEGMENTS_XLABEL`); "per handshake" moved into the
   suptitle, which is now wrapped to <= ~60 characters per line so it also fits the 6.4 in single-panel
   figure. Regression test `test_fig4_panel_xlabels_do_not_overlap` (2 and 4 panels) draws the figure on
   an Agg canvas and asserts adjacent `xaxis.get_label().get_window_extent()` boxes do not overlap and
   the last one lies inside the figure.
3. **Fig5 width scaled with RTT x loss (40 in strip on the default grid).** `tail_latency` is now a
   kex-rows x RTT-columns grid (`fig.subplots(len(kexes), len(rtts), sharey=True)`) with the loss
   values as the x positions inside each panel (`/jN` suffix when jitter > 0), cert x depth variants
   offset side by side as before; width = `min(MAX_FIGURE_WIDTH_IN = 12, 0.6 + cols * max(2.0,
   0.4 * n_loss + 0.7))`, height `0.8 + 2.3 * rows`. The SPEC default grid renders at 12 x 7.7 in
   (3600 x 2310 px at 300 dpi). CSV rows are unchanged. `test_fig5_default_grid_fits_a_page` builds the
   5 x 5 x 3 x 2 certs x 3 depths grid and asserts figure/PNG width <= 12 in, landscape aspect, 15
   panels, unrotated tick labels; `test_fig5_small_grid_matches_conditions` checks titles and ticks.
4. **Asymmetric error bars were never asserted.** `TestErrorBars`: a direct `_yerr` unit test
   (`[[1.0], [3.0]]` for p25/p50/p75 = 9/10/13, NaN and inverted inputs clip to 0) and
   `test_drawn_error_bars_match_csv_p25_p75` (fig1 and fig2), which records every `Axes.errorbar`
   call via `monkeypatch` on a right-skewed dataset (`skewed_dataset()`: valid-trial offsets
   0,0,0,1,2,4,8,16,32 ms -> p25 = base, p50 = base + 2, p75 = base + 8) and asserts
   `yerr.shape == (2, len(xs))`, `yerr[0] == p50 - p25(csv)`, `yerr[1] == p75(csv) - p50`, and that
   the two rows differ. The default `build_dataset()` values are untouched (its hand-computed +2/+4/+6
   assertions still hold); `build_dataset` only gained keyword-only grid overrides
   (`latencies/losses/kexes/certs/depths`) used by the new layout tests.
5. **Module-level mutable tables.** `KEX_STYLE`, `CERT_LINESTYLE`, `RC` (plots.py) and
   `QUANTILES`, `NS_TO_MS_METRICS`, `PACKET_COUNT_METRICS` (queries.py) are `types.MappingProxyType`
   typed `Final[Mapping[...]]`; `CSV_HEADER` is a `tuple[str, ...]` (`csv.DictWriter` accepts it; the
   two test assertions now compare against `list(CSV_HEADER)` / `tuple(record)`).
   `test_module_tables_are_read_only` guards it. The Integration note above that called
   `DEFAULT_CELL_PROFILES` "the one module-level mutable object" predates this. NOT changed (capture
   area, not mine): `capture.py` `_PCAP_MAGICS` (line ~373) and `NAMED_GROUPS` (line ~909) should get
   the same `MappingProxyType` wrapping with `Final[Mapping[int, ...]]`.
6. **Import-time `matplotlib.use("Agg")` removed** together with the five `# noqa: E402` markers;
   imports are contiguous and sorted again. `Figure.savefig` already picks the Agg renderer for `.png`
   and the SVG renderer for `.svg` from the suffix, so no canvas is attached explicitly and pyplot is
   still never imported. Module docstring reworded accordingly (matches pcap-analysis.md §6.3).
   `test_import_has_no_backend_side_effect` runs a subprocess probe asserting the raw `backend`
   rcParam is unchanged by the import and `matplotlib.pyplot` is not in `sys.modules`.

Observed during the full-suite run, not caused by these changes (neither module imports
`pqbench.analysis`, and `pqbench/capture.py` / `pqbench/sweep.py` were being modified concurrently
by other fixers while this ran): `tests/test_capture.py::test_syn_retransmit`,
`tests/test_capture.py::test_foreign_rst_counted_and_excluded`,
`tests/test_sweep.py::test_executor_configures_netem_once_per_profile_and_commits_every_trial` failed.

## Fixes (capture)

Review fixes applied to the capture area (`pqbench/capture.py`, `tests/test_capture.py`, `tests/pcap_synth.py`,
plus the capture research docs). `tests/test_capture.py`: 48 -> 65 tests, all passing.

1. **tcpdump stop summary was never parsed (major).** `SUMMARY_RE` required the comma-joined one-line form,
   which tcpdump prints only on SIGUSR1/SIGINFO (`info(0)`). On the SIGINT / normal-exit path of a live
   capture tcpdump 4.99.6 calls `info(1)` (verified in tcpdump.c: `pcap_loop` returns after `pcap_breakloop`
   -> `info(1)`), which prints three separate, unprefixed lines (`N packets captured`, `N packets received by
   filter`, `N packets dropped by kernel`, plus `N packets dropped by interface` on its own line when
   non-zero). Consequence before the fix: every real trial stored NULL tcpdump counters and `CAP_KERNEL_DROPS`
   could never fire. Now `CAPTURED_RE`/`RECEIVED_RE`/`DROPPED_RE` are searched independently over the whole
   stderr by `parse_tcpdump_summary()` (a counter may be absent: `pcap_stats: <err>` only, or nothing after
   the SIGKILL fallback); the "summary missing" warning fires only when all three are absent and names the
   SIGKILL case. `SUMMARY_RE` is kept as a convenience that matches both forms (separator `,\s*` or newline)
   but is no longer the parse path. Tests and the fake `tcpdump` script now emit the real three-line form;
   the one-line SIGINFO form, the four-line interface-drops form, a partial summary and `dropped_by_kernel > 0`
   (the CAP_KERNEL_DROPS data path) are asserted. **Deviation from DESIGN §7** (`SUMMARY_RE` definition) —
   the design text is wrong; see "needed elsewhere" below.
2. **FIN riding on a data segment** (Linux `tcp_send_fin()` tacks FIN onto the last unsent skb) was invisible:
   spurious `NO_CLOSE` and no FIN-retransmit detection. `saw_fin` is now set for every FIN frame; the FIN
   rule runs on `rel + payload_len` (the FIN's own sequence number) for every FIN frame and is skipped when
   the frame is already a data retransmission, so an FPA repeat is counted once. `HandshakeFixture` gained
   `fin_on_data=True` (FPA close_notify frames, no standalone FINs).
3. **Duplicate-ACK rule ignored the window.** `TcpFrame.win` (raw 16-bit field, `tcp.win`) was added and a
   dup ACK now requires `ack == last_ack[d] and win == last_win[d] and win != 0` (RFC 5681 / Wireshark;
   `last_*` taken from the last ACK-bearing frame in the direction, data segments included). Window updates
   and zero-window ACKs are no longer dup ACKs. SACK equality is deliberately NOT required (ACKs carrying new
   SACK blocks are the canonical loss signal).
4. **Truncated headers are a capture defect, not `IP_FRAGMENTS`/foreign.** `FrameDecoder.decode` now separates
   the fragment test from the "dpkt left bytes" test; a record with `caplen < wire_len` whose cut falls inside
   the Ethernet/IP/TCP header is counted only in `truncated_frames` (-> `CAP_TRUNCATED`), never as a fragment
   (an emulation code that would fail the trial) nor as stray (-> `CAP_FOREIGN_FRAMES`). A *full-length* frame
   with an undecodable TCP header is still `malformed` -> foreign.
5. **SYN/SYN-ACK retransmits now carry `is_retransmit=True`** (FIN retransmits already did), so
   `sum(packets.is_retransmit) == trials.retransmit_count` for every retransmit kind. Prototype mirrored.
6. **Warn-tier `CAP_FOREIGN_FRAMES` no longer clears `capture_ok`.** `CAPTURE_WARN_CODES = {"CAP_FOREIGN_FRAMES"}`
   and the shared predicate `capture_usable(codes)` were added; `CaptureSummary.capture_ok` uses it. Foreign
   frames are excluded from every metric by the 4-tuple match (the row and packets of a capture with a stray
   RST equal the clean capture, asserted), so they are recorded (`foreign_frames`, `capture_issues`) but do not
   NULL the packet columns. `NO_CLOSE` is not in the set (it never had a `CAP_` prefix). **Deviation from
   DESIGN §7** (`capture_ok` text). NOTE: `sweep.build_trial` still recomputes the predicate inline — see below.
7. **Fixture ACKs are cumulative.** `HandshakeFixture` (and the prototype) acknowledge the contiguous prefix
   received so far instead of the highest segment seen, so in the `reorder` scenario the duplicate ACK is the
   ACK after the early segment (as on a real receiver), not after the hole-filler; the test pins the position.
8. **`subprocess` import removed from `capture.py`** (DESIGN §4 prohibition). Interim: `PacketCapture._wait`
   uses the same broad `except Exception -> poll()` as `runner._wait` (documented in its docstring) until the
   command seam re-exports the exception type. A guard test asserts `capture.py` has no `subprocess` import.
   `tests/test_capture.py` still raises `subprocess.TimeoutExpired` from its fake (what a real `Popen.wait`
   raises; identical class object to the future alias).

Also: `TcpFlowAnalyzer` docstring, `pcap-analysis.md` §1 (summary format), §2.3 rows (SYN/FIN/dup-ACK),
§4 (`CAP_FOREIGN_FRAMES` severity), `netns-netem.md` §6.3 step 3 (wrong "VERIFIED one line" claim corrected),
prototype header lists what is / is not mirrored.

### Needed elsewhere (not in the capture area; described, not applied)
- `pqbench/commands.py` (netns): add `ProcessTimeout = subprocess.TimeoutExpired` (in `__all__`) and
  preferably `def wait_bounded(proc: ProcessHandle, timeout: float) -> int | None` (`try: return
  proc.wait(timeout=timeout) except ProcessTimeout: return proc.poll()`); name `ProcessTimeout` in the
  `ProcessHandle.wait` / `FakeProcess` docstrings and raise it in `FakeProcess.wait`. Then `capture.py`
  `_wait` and `runner.py` `_wait` (lines 655-661, broad catch) become `wait_bounded`, and
  `tests/test_capture.py:14` imports `ProcessTimeout` from `pqbench.commands`.
- `pqbench/sweep.py` `build_trial` (runner area, lines 825-826): replace the inline predicate with
  `capture is not None and capture_usable(outcome.capture_anomalies)` (`from pqbench.capture import
  capture_usable`) — until then the stored `trials.capture_ok` and the 5 % abort still treat a stray RST as
  a capture failure. `tests/test_sweep.py` near line 564: `("CAP_FOREIGN_FRAMES",)` with capture ->
  `capture_ok True`; `("CAP_FOREIGN_FRAMES", "CAP_KERNEL_DROPS")` -> `False`.
- `docs/DESIGN.md` (design owner): §7 line 967 `SUMMARY_RE` -> the three independent patterns /
  `parse_tcpdump_summary`; §7 line 1024 `capture_ok` -> "no `CAP_`/`TLS_` code except the warn-tier
  `CAP_FOREIGN_FRAMES` (`capture_usable`)"; §8.2 step 5 note that tcpdump's stderr summary is the multi-line
  `info(1)` form; §4 lines 667/724 `# raises ProcessTimeout (= subprocess.TimeoutExpired, re-exported by
  commands.py)` and list `ProcessTimeout`/`wait_bounded` in the module API; §13 new decision: foreign frames
  are excluded from every metric by the 4-tuple match and therefore do not make a capture unusable.
- `docs/IMPLEMENTATION-NOTES.md` Integration section (lines ~351-352) still mentions the `TimeoutExpired`
  import in `capture.py`; superseded by this section.
- `tests/test_runner.py:390` stub stderr `"tcpdump: 20 packets captured"` is cosmetic (parsing bypassed).

## Fixes (rust)

Review fixer pass over `pqbench-core/**` (2026-09-20). Verified after the changes: `cargo build --release`
(zero warnings), `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`, `cargo test --release`
(35 unit + 10 loopback integration tests, all green; was 27 + 7). Findings fixed, by number:

1. / 5. **`CountingStream` forwards `write_vectored`** (`counting.rs`). rustls writes every queued record of
   a flight with ONE `write_vectored` (`ChunkVecBuffer::write_to`, up to 64 iovecs); std's default on the
   wrapper wrote only the first slice via `write()`, so ServerHello, the 6-byte CCS and the encrypted
   records left as three `write()` syscalls = three TCP segments on a `TCP_NODELAY` socket, and the
   client's CCS + Finished as two. `is_write_vectored` is deliberately NOT overridden (unstable
   `can_vector`, E0658 on stable; rustls never consults it). Effect, measured over 127.0.0.1 with the
   release binary and a Python `TCP_INFO` probe (`tcpi_data_segs_in`): the 755 B classical/ecdsa/depth1
   server flight now arrives as **1** data segment (was 3) and the client's CH + CCS/Finished +
   close_notify as **3** (was 4). Server `write_calls` is **1 in all 18 (kex, profile, depth) cells**
   (was 3); client `write_calls` is 2 for the ECDSA cells (ClientHello, then CCS+Finished in one writev)
   and 3 for the ML-DSA cells (the 6.7–15.8 KB flight spans several reads, so rustls emits the CCS
   before the Finished — legitimate). `write_calls` semantics are now "one per `write()`/`write_vectored()`
   call, i.e. one per syscall". Byte counters and the `client_hello_bytes`/`server_flight_bytes`
   identities are unchanged (loopback tests still assert them). Record boundaries no longer imply segment
   boundaries: the kernel segments the flight at the MSS, exactly as rustls-over-`TcpStream` does. The
   client's close_notify still leaves as its own segment (queued after handshake end, written by
   `flush_pending`), so the `coalesced_close_notify_bytes` correction above stays valid. Any future
   `FecTransport` wrapper placed above the `CountingStream` must forward `write_vectored` too, or this
   artefact returns (noted in `transport.rs`' contract by this section; the trait itself is unchanged).
2. **Configuration-phase rustls errors are `config` / exit 2** (`error.rs`, `config.rs`, `handshake/client.rs`).
   New helper `PqbenchError::config_tls(rustls::Error) -> PqbenchError::Config("tls configuration: …")`
   (no new enum variant; DESIGN §3.7 fixes the variant list) applied at `roots.add` (undecodable CA
   DER), both `with_protocol_versions`, `with_single_cert` (chain/key mismatch → message contains
   `KeyMismatch`) and `ClientConnection::new` (pre-connect). Previously these exited 1 with kind `tls`,
   which the sweep treats as an ordinary trial failure — a bad `--cert-dir` would have burnt the whole
   grid instead of aborting after three consecutive configuration failures. `ServerConnection::new`
   (after `accept()`, after READY) is intentionally left as a trial error (`tls`/exit 1; it cannot fail
   with the default fragment size) so exit 2 keeps implying "no READY". Handshake-time TLS errors are
   still `tls`/exit 1 via `from_io` (`wrong_ca_is_a_tls_failure_with_exit_1` still passes).
3. / 7. **The trial deadline is enforced per syscall** (`counting.rs`, both handshakers, `abort_close`).
   rustls' `complete_io` runs the whole handshake inside one call and swallows a socket timeout once
   bytes moved in that call, so the once-off `SO_RCVTIMEO` let a peer that stalled after partial
   progress hold the process for up to ~2× `--timeout-ms`. `ByteCounters` now carries a deadline
   (`set_deadline`/`clear_deadline`/`deadline`/`remaining_before_deadline`); every `read`/`write`/
   `write_vectored` of the `CountingStream` first fails with `TimedOut` if the deadline has passed
   (without touching the socket) and otherwise re-arms the socket timeout to the remaining time through
   the new `counting::ArmTimeout` trait (`SO_RCVTIMEO`/`SO_SNDTIMEO` for `TcpStream`; no-op defaults for
   in-memory test doubles, so `impl<S: Read + ArmTimeout> Read for CountingStream<S>` is the one
   signature change vs. DESIGN §3.3). The handshakers set the deadline to `t0 + timeout` before the
   handshake and move it to `now + min(remaining, CLOSE_BOUND)` for the close (the per-phase
   `set_read_timeout` calls through the `control` dup are gone; the once-off socket timeouts at setup
   remain as an upper bound). `abort_close` takes the `&ByteCounters` and does the same for its 500 ms
   bound. `TcpStream::connect_timeout` now uses `remaining_budget(t0, timeout)`. Cost: one
   `setsockopt` (~1 µs) per socket call, ~6 per handshake, inside `handshake_ns`, identical for every
   cell and role. `tests/loopback.rs::stalled_peer_times_out_within_the_budget` (fake peer sends a
   5-byte record header at 700 ms of a 1000 ms budget, then stalls) asserts exit 3 / `timeout` within
   1.4 s on both roles (was ~1.7 s). Python side (not changed here, see "For other areas").
4. **`--timeout-ms 0` is rejected by clap** (`main.rs`): `value_parser!(u64).range(1..)` on both
   subcommands → usage error, exit 2 (was an `io: cannot set a 0 duration timeout` trial failure).
6. **Server `handshake_ns` starts at the first TLS byte READ** (`counting.rs`, `handshake/server.rs`).
   `first_read_at` is stamped when the first `read()` is *issued* — on the server ≈ `accept()`, because
   rustls issues the read immediately and it blocks until the ClientHello arrives (RTO-scale under
   loss). New marker `first_data_read_at` (stamped after the first `read()` returning ≥ 1 byte; never on
   `Ok(0)`/`Err`), exposed as `ByteCounters::first_data_read_at()` / `CounterSnapshot::first_data_read_ns`,
   is now the server anchor: `handshake_ns = handshake_end − first_data_read_at`. **No JSON schema
   change**: `timestamps.first_read_ns` keeps its "first read() issued" meaning on both roles (it stays
   a useful diagnostic: `first_read_ns − accept_ns` = accept→read gap). Loopback effect ≈ −20 µs;
   `tests/loopback.rs::server_handshake_ns_excludes_the_client_hello_wait` (TCP relay holding the
   ClientHello 300 ms) asserts server `handshake_ns` < 100 ms while `total_ns` and client `handshake_ns`
   exceed 300 ms.
8. `accept_timeout_is_exit_3_after_ready` now asserts `timestamps.accept_ns` (the old top-level
   `v["accept_ns"]` was always null) plus `first_read_ns`/`handshake_end_ns`/`handshake_ns`/`total_ns`/
   `peer_addr` null.
9. **gen-certs ecdsa_p256 failure is typed** (`certs.rs`, `main.rs`): `generate()` keeps the
   `rcgen::Error` and returns `PqbenchError::CertGen(err)` for `ecdsa_p256` (kind **`certgen`**, exit 1;
   was `Config("ecdsa_p256 …")` sniffed by message prefix, kind `config`); `mldsa44` unavailability is
   still data (`available:false` + `reason`, exit 0). `main.rs` maps `CertGen → 1`, everything else
   `→ 2` (explicitly not `e.exit_code()`, which would give `Io` exit 1 against DESIGN §2.2). This
   supersedes the `gen-certs failure output` bullet of the I1 notes above.
10. **Exit-2 JSON reports the configured transport** (`main.rs`): `run_handshaker` takes
    `transport_name` and both call sites pass `h.transport.name()`; the failure path no longer
    hard-codes `TcpTransport.name()`. Refactored into `handshaker_outcome()` (pure) + `run_handshaker()`
    (prints) so `config_failure_result_reports_the_configured_transport` can assert `"transport":"stub"`
    with a stub `Transport`. The now-unused `Transport` import was dropped.

Additive API beyond the I1 list above: `ByteCounters::{first_data_read_at, set_deadline, clear_deadline,
deadline, remaining_before_deadline}`, `CounterSnapshot::first_data_read_ns`, `counting::ArmTimeout`
(+ impl for `TcpStream`), `PqbenchError::config_tls`, `main::handshaker_outcome`. Signature changes:
`handshake::abort_close(conn, io, &ByteCounters, control, start, timeout)` (new 3rd parameter);
`CountingStream`'s `Read`/`Write` impls require `S: ArmTimeout`.

DESIGN.md updated to match (§2.5 `handshake_ns`/`read_calls`/`write_calls` rows, §3.1 builder sketch,
§3.3 counting sketch, §3.6 client steps 2–4 and server steps 3/5, §3.7 comment, §13.8).

For other areas (not changed here):
- `pqbench/runner.py` (finding 3, item 4): the subprocess kill timer equals `--timeout-ms`, so even a
  perfectly enforced Rust deadline races the kill and the `timeout` JSON is rarely observable. Give the
  kill timer a grace margin (e.g. `timeout_s + 2.0`) or pass `--timeout-ms = (timeout_s − grace) * 1000`.
- `pqbench/sweep.py` `_default_cell` (`base_frames` classical 7 / hybrid 9): derived from the old 3+3
  send pattern; a loss-free classical handshake now has ~5 data frames. Duration estimate only, and the
  smoke run recalibrates it.
- `tests/fake_core.py`: the fake server derives `handshake_ns` from `first_read_ns` stamped before
  `recv` (lines ~76–79, ~261); the real binary now anchors on the return of the first non-empty read.
  Python tests are unaffected in outcome, but the fake should stamp after the first non-empty `recv`
  to mirror the corrected meaning.

## Fixes (cli-docs)

Review fixes applied 2026-09-20 (all seven confirmed findings for area cli-docs). Files touched:
`pqbench/cli.py`, `tests/test_cli.py`, `README.md`, `Makefile`, `docs/DESIGN.md` (§11, §13.12, new
§13.21/§13.22). Nothing outside the area was edited; the two changes that belong to other areas are
listed at the end.

1. **`--resume` re-validates the environment** (finding cli.py:1429). New pure helper
   `environment_drift(stored, current) -> (hard, soft)` over `ENV_DRIFT_HARD_FIELDS`
   (`rustls_version`, `provider_name`, `provider_version`, `pqbench_core_version`, `kernel_version`,
   `wsl_version`, `cpu_model`, `kex_available`, `cert_profiles_available`, `initcwnd`) and
   `ENV_DRIFT_SOFT_FIELDS` (`ac_power`, `cpu_count`, tcpdump/iproute2/ethtool/python versions); the git
   SHA is compared strictly, a bare `-dirty` flip is soft, `captured_at`/`hostname` are never compared.
   `validate_resume(repository, config, requested, seed, env, *, allow_env_drift) -> ResumeDecision`
   is now the single resume validation (YAML, seed, environment) and is called through
   `_resume_precheck` both before the sudo re-exec (best effort as the user) and authoritatively as
   root; `EnvironmentInfo.from_json` failures degrade to a warning so an older/foreign DB still
   resumes. Hard drift → `CliError` exit 2 unless the new `sweep --resume … --allow-env-drift`
   (`SweepInvocation.allow_env_drift`, forwarded by `to_argv`; `smoke` defaults it to False). With the
   flag — and always for soft drift — a dated `resumed <iso> with environment drift: field: old ->
   new; …` line is appended to `runs.notes` by `append_run_note` (read-modify-write through the
   existing `ResultRepository.update_run_notes`; the atomic `reopen_run(notes_append=)` variant is a
   storage-area change, see below). The `runs` row keeps the original environment; the note carries
   the rest. Tests: `test_environment_drift_classifies_fields` (root-free unit test),
   `test_sweep_invocation_forwards_allow_env_drift_only_with_resume`,
   `test_sweep_resume_refuses_environment_drift_unless_allowed` (root path: rustls change → exit 2,
   with the flag → 0 + note, `-dirty` flip → 0 + note, still one run row),
   `test_sweep_resume_precheck_as_user_refuses_env_drift_before_sudo` (user path refuses before any
   sudo; with the flag the printed root command carries `--resume 1 --allow-env-drift`).
2. **`init-db --path`** (finding cli.py:1771): `--db` and `--path` share `dest="db"`; `--path` is
   scoped to `init-db`. `test_init_db_and_list_runs` asserts the SPEC spelling creates the file.
   DESIGN §11 line + §13.21; README §3 (walkthrough now shows `init-db`) + §8.
3. **README §1.1 custom-kernel fallback** (finding README.md:66): the `%USERPROFILE%\.wslconfig` and
   `kernel=C:\\…` notations are gone; the fallback describes the `.wslconfig` step in words (Windows
   user profile, backslashes doubled, see Microsoft's documentation), keeps `wsl --shutdown` (the SPEC
   banner uses it) and adds a sentence flagging it as the single unavoidable Windows-side step
   (DESIGN §13.22, README §8). grep over README/Makefile/cli.py/YAMLs/pyproject/DESIGN for `C:\`,
   `%USERPROFILE%`, PowerShell, winget: no hits.
4. **`write_calibration` always loadable** (finding cli.py:1247): every cell now carries
   `data_frames` — the median of capture data when available, otherwise the default profile's value
   from `sweep.DEFAULT_CELL_PROFILES` next to the measured flight size (cell skipped when no default
   exists); nothing is written when `fixed_s` is None, because a `null` would make
   `SweepPlanner.load_calibration` reject the whole file. `test_write_calibration_without_capture_data_stays_loadable`
   round-trips a fake repository (one cell with `capture_ok=False`/`None` counts) through the real
   `SweepPlanner.load_calibration` and checks the no-`fixed_s` case writes nothing.
5. **Python >= 3.11** (finding README.md:38): `EnvChecker.check_python_version()` is the first line of
   the `check-env` report (`MIN_PYTHON = (3, 11)`; FAIL detail `python X.Y.Z < 3.11 required` with
   deadsnakes/venv hints; reachable on 3.10 because `cli.py` imports siblings lazily). README §1 step 3
   states the requirement, §2.1 gains the row, §9 gains the `requires a different Python` and the
   `--resume … environment differs` rows; Makefile `SYS_PYTHON ?= python3` makes the venv interpreter
   overridable (`make venv SYS_PYTHON=python3.11`, documented in README §7); DESIGN §11 paragraph.
   Test `test_check_env_python_version_is_first_and_fails_below_3_11` (monkeypatched `sys.version_info`).
6. **Annotations instead of `Any`** (finding cli.py:1166): the `TYPE_CHECKING` block imports
   `ModuleType`, `FigureOutput`, `EnvironmentInfo`, `NamespaceManager`/`NetemController`/`RttVerifier`,
   `NetworkProfile`/`TrialConfig`, `TrialRunner`, `Trial`, `ResultRepository`,
   `CellProfile`/`DurationEstimate`/`SweepConfig`/`SweepExecutor`/`SweepPlanner`/`SweepResult`; every
   signature named in the finding (`determine_availability`, `resolve_calibration`, `write_calibration`,
   `resolve_resume_run_id`, `_print_plan_head`, `_print_rtt_table`, `run_analysis`, `_selftest_capture`
   with `capture`/`profiles: ModuleType`, the four executor factories) is typed. Only `_import`,
   `_construct` and the JSON payload `dict[str, Any]` keep `Any`. Verified by resolving every
   annotation in the module with `typing.get_type_hints` against the real classes (170 callables and
   classes, all resolve; every `TYPE_CHECKING` import is used).
7. **`execute_sweep` decomposed** (finding cli.py:1315): module-level steps `load_sweep_config`,
   `_resume_precheck`/`validate_resume`, `plan_sweep -> PlannedSweep`, `print_plan_summary`,
   `create_run`, `build_executor` (typed factories mirroring `SweepExecutor.__init__`) and
   `report_sweep`; `execute_sweep` is a ~100-line orchestrator. The dead root-side re-validation (old
   lines 1431-1436) is deleted rather than moved: as root the pre-check is authoritative and its open
   `ResultRepository` handle is reused (no second connection; the `finally: close()` + chown block is
   unchanged). The existing 13 sweep/smoke/resume tests pass unchanged and remain the regression net.

Needs another area (described, not changed):

- `pqbench/storage/repository.py` (I4): `reopen_run(run_id, *, notes_append: str | None = None)` using
  the `CASE WHEN notes = '' THEN ? ELSE notes || char(10) || ? END` SQL already in `finish_run`, so the
  drift note is appended atomically in the reopen transaction; `cli.append_run_note` (read-modify-write
  over `update_run_notes`) can then go and `SweepExecutor.execute(..., resume=True)` would pass the note.
- `pqbench/sweep.py` (I5): (a) make `SweepPlanner.load_calibration` per-cell tolerant for user-supplied
  `--calibration` files — `value.get("data_frames", default.data_frames)` /
  `value.get("server_flight_bytes", default.server_flight_bytes)` with
  `default = DEFAULT_CELL_PROFILES.get(key) or _default_cell(*key)`, skipping and logging a malformed
  cell instead of returning None for the whole file; (b) `SweepExecutor._environment` (sweep.py:570) is
  assigned but never read — drop it, or use it (e.g. to compare against the stored run on resume).

Verification: `.venv/bin/pytest -q tests/` → 527 passed (`tests/test_cli.py`: 62, six new);
`.venv/bin/pqbench init-db --path <tmp>/spec.db` → exit 0 and the file exists;
`pqbench sweep --config configs/sweeps/sweep-smoke.yaml --dry-run --seed 1` → `plan: 30 trials`, output unchanged;
`pqbench check-env --no-loopback` → first row `[PASS] python version  python 3.14.4 (>= 3.11)`;
`make -n venv SYS_PYTHON=python3.11 PYTHON=/nonexistent` → `python3.11 -m venv .venv`.

## Fixes (runner)

Review-fix pass over the I5 area (`pqbench/runner.py`, `pqbench/sweep.py`, `pqbench/environment.py`,
`tests/fake_core.py`, `tests/test_{runner,sweep,environment}.py`) on 2026-09-20. Every DESIGN §8 name and
signature is unchanged; `TrialRunner.run(capture_packets=...)` keeps its keyword (cli.py calls it). Whole suite
after the pass: `.venv/bin/pytest -q tests/` -> 527 passed in 42 s. Findings, in the reviewer's numbering:

1. **Exit 2 without JSON is `config`, not `core_output`** (runner.py, both post-READY `CoreOutputError`
   handlers). `fail()` is first-wins, so the `core_output` fail at the parse step shadowed the `rc == 2` branch
   of the verdict; a clap argv error (DESIGN §2.6: message on stderr, no JSON) therefore never fed the
   CONFIG_FAILURES abort and a harness argv bug would have burnt through all 15,000 trials. Now
   `fail("config" if rc == 2 else "core_output", f"... {exc}; stderr: {_tail(stderr)}")` for the client and the
   server; the stderr tail is kept because it is the only diagnostic clap leaves. The pre-READY path
   (`_parse_quietly` -> None -> rc == 2) was already right and is now tested too.
2./5. **`HANDSHAKE_FASTER_THAN_RTT` uses the jitter-aware floor.** `floor_ms = configured_rtt_ms -
   config.profile.jitter_ms` (RTT-level jitter == 2 x per-direction J, netem draws each direction from
   [D-J, D+J)); `threshold_ns = 0.9 * floor_ms * 1e6`, check skipped when `floor_ms <= 0` (jitter == latency is a
   legal profile; `RttVerifier` still guards it at block level). No signature change: `config.profile` was already
   in scope. The per-trial floor is deliberately looser than RttVerifier's `configured - 2*J_dir - 0.5 ms`: one
   handshake is a single draw, not a median of 20. jitter = 0 behaviour is byte-identical (`0.9 * rtt`).
   Docs: DESIGN §8.2 step 7, §13.24, pcap-analysis.md §4 row, `_runner_anomalies` docstring.
3. **Trial + packets commit — partial (storage method needed).** sweep.py now builds the `PacketRecord` list
   BEFORE the insert (`_packet_records`, placeholder `trial_id=0`, re-parented by `insert_packets`) and commits
   the packets rows immediately after the trial row in `_store(row, records)`, with the ownership hook moved
   after both (`_adopt_outputs`). Defence in depth: on `--resume` with `capture_packets` the executor lists
   stored trials with `capture_ok=1`, non-zero `packet_count_*` and zero `packets` rows (WARNING + a line in
   `runs.notes`; legitimately empty captures are excluded) so the retained pcap can be re-parsed.
   **Out of area (storage):** the clean fix is
   `ResultRepository.insert_trial_with_packets(trial: Trial, packets: Sequence[PacketRecord]) -> int` — inside ONE
   `_transaction`: execute `_INSERT_TRIAL`, take `cursor.lastrowid`, re-parent the packet rows onto it,
   `executemany(_INSERT_PACKET, ...)`, commit; keep `insert_trial`/`insert_packets`. Once it exists the only sweep
   change is the body of `SweepExecutor._store`: `return self._repository.insert_trial_with_packets(row, records)`
   when `records` is non-empty. Storage test to add: one bad `PacketRecord` makes the combined insert raise
   `StorageError` and `count_trials` is unchanged. Also update repository.py:7-9 and the I4 note above.
4. **Tests for the untested paths** (tests/test_runner.py, tests/fake_core.py). New fake modes: `usage_error`
   (clap-style `error: unexpected argument ...` on stderr, nothing on stdout, exit 2, before READY / connect —
   where `Cli::parse()` fails) and `exit2_no_json` (handshake completes, stderr message, no stdout, exit 2 — the
   post-READY server branch). New tests: `test_client_usage_error_without_json_is_config_error`,
   `test_server_usage_error_before_ready_is_config_error`,
   `test_client_exit2_without_json_after_handshake_is_config_error`,
   `test_server_exit2_without_json_after_ready_is_config_error`, `test_hanging_client_with_capture_stops_capture`
   (`_StubCapture` + `hang_client`: `stop_calls == [None]`, `capture_stats` kept, `capture is None`, error_kind
   `timeout`), and `test_capture_path_merges_pcap_and_runner_anomalies` now asserts `len(stop_calls) == 2` (the
   idempotent finally stop on the happy path). `_config()` gained a `profile` parameter.
6. **pcap per trial is the default; `capture_packets` only gates the `packets` table.** New YAML key
   `pcap: bool = True` on `SweepConfig` (allow-list, validation, `to_dict`/`to_json`; `capture_packets: true`
   with `pcap: false` is a config error). The planner sets `TrialConfig.capture_packets = cfg.pcap` — that field
   now means "run tcpdump + PcapAnalyzer for this trial" (module docstring, DESIGN §8.2/§8.3 comments) — so the
   executor's `runner.run(capture_packets=trial.capture_packets)`, `build_trial`'s `capture_ok` ("capture
   attempted") and the `state.captured` / CAPTURE_FAILURES bookkeeping are right without a new field; the
   `packets` insert is gated on `self._config.capture_packets and trial.capture_packets and outcome.capture`.
   With the default grid every trial now gets `packet_count_*`, `max_packet_size`, `retransmit_count`,
   `data_packet_count_*`, `capture_ok=1` and the pcap emulation guards (MTU_OVERSIZE, MSS_MISMATCH, IP_FRAGMENTS,
   HRR, pcap KEX_MISMATCH) — figure 4 renders and DESIGN §13.16 holds — while `packets` stays empty (SPEC §4.4
   opt-in). `to_json` changed (new key) — acceptable, no runs exist yet. Duration model unchanged: `T_fixed` is
   calibrated from the smoke run, which already captures. Footprint: ~15-20 frames x ~1.5 KB ≈ 30 KB per pcap,
   ≈ 0.5 GB under `runs/<run_id>/pcaps/` for 15,000 trials. Tests: `test_default_split_runs_tcpdump_for_every_trial_but_stores_no_packet_rows`,
   config default/round-trip/rejection cases; `_small_config()` in test_sweep.py sets `pcap: False` so the
   executor tests that do not care about captures are unchanged. DESIGN §13.23 records the decision.
   **Out of area, still to do:** (a) `sweep.yaml` / `configs/sweeps/sweep-smoke.yaml` (I7): add `pcap: true` and rewrite the
   `capture_packets` comment (sweep.yaml:44-46 currently says "with false no tcpdump runs at all"); the smoke
   YAML comment should read "stores per-packet rows"; (b) `cli.py:1564` log line: print `pcap=` next to
   `capture_packets=`; `cli.py:1622` `capture_point="veth-c-post-qdisc"` should become `'none'` when
   `config.pcap` is false (schema.sql:18 is `TEXT NOT NULL DEFAULT`, so the value is fine) and mention it in
   `runs.notes`; (c) `plots.py:476` annotation text "capture_packets off or capture_ok = 0" -> "pcap off or
   capture_ok = 0"; (d) README.md:13/151/259 wording ("if capturing" -> always unless `pcap: false`; the
   `packets` opt-in wording at 259 is already right); (e) optional, profiles.py: a `TrialConfig.capture_pcap`
   rename would make the per-trial name match — not required, the semantics are documented on the existing field.
7. **`runs.wsl_version` = `wslinfo` release** (environment.py). `["wslinfo", "--version"]` (the flag this build's
   `--help` documents) then `["wslinfo", "--wsl-version"]` through the injected runner, accepted when rc == 0
   and the stripped stdout fullmatches `\d+(\.\d+){1,3}` (FakeRunner's default response is rc 0 with empty stdout,
   so the regex is what makes `test_ac_power_without_sysfs_is_unknown` still yield "unknown"); otherwise
   "unknown". The `/proc/version` banner is NOT a fallback (it restates `kernel_version` and would make the column
   heterogeneous). Verified here: both flags print `2.7.14.0`. No new `EnvironmentInfo` field (no ripple into
   conftest/test_storage/test_sweep constructors). Tests: machine test conditional on `shutil.which("wslinfo")`,
   scripted runner expects `wslinfo --version`, `test_wsl_version_parsing` (legacy-flag fallback, usage text,
   timeout), rc 127 -> "unknown". DESIGN §8.1 line and §13.26.
8. **Duplicate grid values rejected** (`SweepConfig.__post_init__`): `latencies_ms`, `jitter_ms`, `losses_pct`
   now get the same `len(set(x)) != len(x)` check as `chain_depths`/`kex_configs`/`cert_profiles`
   (`SweepConfig(latencies_ms=(20, 20), repetitions=12, warmup=2)` used to plan one cell with 24 trials and 2
   warm-ups). Tests: three YAML rejection cases + a direct-construction case.
9. **Resume re-warms** (`SweepExecutor._prewarm`, once per resumed execution): the first block with pending
   trials runs `min(warmup, len(pending))` of its pending configs once more with `capture_packets=False`,
   discards the outcomes (no insert, no `executed/failed/captured` change, one log line), but still feeds
   `error_kind == "config"` into `consecutive_config_failures` (a broken binary aborts before any measured
   trial). Nothing is stored with `repetition_index >= repetitions` (would break the `is_warmup count per cell
   == warmup` invariant and `runs.warmup_count`). Audit trail via `get_run().notes` + `update_run_notes`:
   `resumed <iso>: N discarded warm-up handshake(s) before plan index I` (a `StorageError` there is logged, not
   fatal). Tests: `test_executor_resume_skips_stored_trials_and_whole_blocks` extended (first `warmup` calls are
   the discarded pre-warm, `count_trials` unchanged, note present, earlier notes kept),
   `test_resume_prewarm_config_failures_abort_before_any_measured_trial`. DESIGN §8.3 step 2 and §13.25.
10. **`_wait` no longer swallows every exception.** Only `subprocess.TimeoutExpired` means "still running";
    anything else propagates to `run()`'s last-line catch (`runner_error`, `_LOG.exception`). Because runner.py
    honours DESIGN §4's "no subprocess import outside commands.py", the match is by class identity
    (`_is_process_timeout`: `type(exc).__module__ == "subprocess" and __name__ == "TimeoutExpired"`), documented
    as becoming a plain `isinstance` once `pqbench.commands` exports an alias. `_terminate` SIGKILLs the child
    before re-raising a non-timeout `wait()` error, and the `finally` cleanup wraps `_terminate` so `run()` keeps
    its never-raises contract (falls back to `poll()` for the exit code). Test:
    `test_non_timeout_wait_failure_is_runner_error_and_server_still_killed` (a wrapper handle whose `wait()`
    raises RuntimeError around a real `slow_server` Popen: error_kind `runner_error`, signals SIGTERM then
    SIGKILL, the real process is dead). **Out of area (commands.py, netns area):** add
    `ProcessTimeout = subprocess.TimeoutExpired` (+ `__all__`, `ProcessHandle.wait` docstring); runner.py then
    imports it and `_is_process_timeout` goes away; capture.py:415 (which now uses a broad catch after the capture
    fixer removed its `subprocess` import) can catch the same alias.

Rejected: none. Two cross-area shapes were consciously not implemented (finding 3's single-transaction method,
finding 6's `TrialConfig` field rename) — see the "Out of area" notes above for the exact change each area needs.

## Gap fixes (capture)

Completeness-critic gap for SPEC §4.1 ("No module-level mutable state"): the last three plain module-level
`dict`s in the package were `capture.py` `_PCAP_MAGICS` and `NAMED_GROUPS` (left over from "Fixes (analysis)"
item 5, which flagged them as capture-area work) and `storage/repository.py` `_TABLE_COLUMNS`. `Final[...]` only
prevents rebinding the name; a `dict` behind it is still mutable.

1. **`capture.py`.** `_PCAP_MAGICS` and `NAMED_GROUPS` are now `types.MappingProxyType` typed
   `Final[Mapping[int, tuple[str, int]]]` / `Final[Mapping[int, str]]` (`Mapping` from `typing`, matching the
   file's existing `Iterable`/`Iterator`/`Sequence` imports; `MappingProxyType` from `types`). The only reader
   (`PcapFrameReader.__init__`, `_PCAP_MAGICS[magic]`) and `NAMED_GROUPS[...]` lookups are unchanged - a
   `MappingProxyType` supports `__getitem__`, `in`, `.items()` etc. Contents (four pcap magics; nine rustls
   0.23.45 named-group codepoints) are byte-for-byte the same.
2. **`storage/repository.py`.** `_TABLE_COLUMNS` is a `MappingProxyType` typed
   `Final[Mapping[str, tuple[str, ...]]]` (`Mapping` added to the existing `collections.abc` import). Its one
   reader, `ResultRepository.check_schema` (`.items()`), is unchanged.
3. **Guard tests**, extending the `tests/test_analysis.py::test_module_tables_are_read_only` pattern:
   `tests/test_capture.py::test_module_tables_are_read_only` (both tables are a `Mapping` and not a `dict`,
   item assignment raises `TypeError`, `.clear()` raises `AttributeError`, spot-checks the X25519 /
   X25519MLKEM768 codepoints and the four magic values, and asserts `ANOMALY_CODES`, `CAPTURE_WARN_CODES`,
   `_SUPPORTED_LINKTYPES` are `frozenset`s) and
   `tests/test_storage.py::TestSchema::test_module_tables_are_read_only` (same mutation checks on
   `_TABLE_COLUMNS`, the four table names, every value a `tuple`, `runs`/`trials` equal `column_names(Run)` /
   `column_names(Trial)`, `METRIC_COLUMNS` a `frozenset`). `test_storage.py` imports
   `pqbench.storage.repository as repository_module` for the private name.

An AST scan of `capture.py`, `storage/repository.py`, `storage/models.py` and `storage/__init__.py` for
module-level `dict`/`list`/`set` literals, comprehensions or constructor calls now finds only the `__all__`
lists, which are the conventional export declaration and stay as lists.

## Gap fixes (runner)

Completeness-critic gap pass over the runner area on 2026-09-20 (`pqbench/sweep.py`, `tests/test_sweep.py`).

1. **`trials.capture_ok` now comes from the shared `capture.capture_usable` predicate** (SPEC §4.2 PacketCapture /
   §4.4 packet columns; "Fixes (capture)" item 6, "needed elsewhere"). `build_trial` used to recompute the rule
   inline as `not any(code.startswith(("CAP_", "TLS_")) ...)`, so a pcap holding one stray frame
   (`CAP_FOREIGN_FRAMES`, warn tier — the frame is excluded from every metric by the 4-tuple match) stored
   `capture_ok=0`, contradicting `CaptureSummary.capture_ok` for the same trial, hid its packet columns from the
   analysis (`queries.py` requires `capture_ok = 1` for pcap-derived metrics; figure 4) and counted toward
   `SweepExecutor`'s 5 % `CAPTURE_FAILURES` abort. Now `build_trial` evaluates
   `capture is not None and capture_usable(outcome.capture_anomalies)` (`from pqbench.capture import
   capture_usable`; no import cycle — `capture.py` imports only the package root). The predicate runs over the
   merged analyzer + runner codes, so the runner-appended hard codes (`CAP_KERNEL_DROPS`, `CAP_START_FAILED`,
   `CAP_STOP_FAILED`, `CAP_ANALYZE_FAILED`) and every `TLS_` code still clear it, and a missing summary is still
   `capture_ok=0` regardless of codes. `capture_ok` stays NULL when `pcap` is off for the trial. The executor's
   `state.capture_failures` bookkeeping reads `row.capture_ok`, so the abort counter follows automatically.
   Tests: `test_build_trial_warn_tier_foreign_frames_keep_capture_ok_true` (`("CAP_FOREIGN_FRAMES",)` with a
   summary -> True, packet columns populated, verdict equals `CaptureSummary.capture_ok`;
   `("CAP_FOREIGN_FRAMES", "CAP_KERNEL_DROPS")` -> False; `("CAP_FOREIGN_FRAMES", "CAP_START_FAILED")` without a
   summary -> False) and the executor-level
   `test_foreign_frames_do_not_count_toward_capture_failure_abort` (MIN_TRIALS_FOR_CAPTURE_FRACTION + 5 trials,
   every pcap with one stray frame: no `SweepAborted`, all rows `capture_ok=1` / `capture_issues=["CAP_FOREIGN_FRAMES"]`
   / `foreign_frames=1`, run status `finished`). The existing `CAP_START_FAILED` / `TLS_STREAM_GAP` / `NO_CLOSE`
   cases in `test_build_trial_capture_requested_but_unusable_is_capture_ok_false` are unchanged and still pass.
   No DESIGN §8 signature changed. DESIGN §7's `capture_ok` sentence ("no anomaly whose code starts with CAP_ or
   TLS_") remains the design owner's to update, as already noted under "Fixes (capture)".

## Gap fixes (analysis)

Completeness-critic gap pass over the I6 area (`pqbench/analysis/plots.py`, `tests/test_analysis.py`) on
2026-09-20. No DESIGN §10 name or signature changed.

1. **Figure 4 empty annotation names the right knob** (SPEC §4.5 figure 4; closes "Fixes (runner)" item 6,
   out-of-area (c)). `Plotter.packet_count_distribution` used to annotate a run with no capture data as
   `no packet-capture data for run N (capture_packets off or capture_ok = 0)`. Since the `pcap` /
   `capture_packets` split, `capture_packets` only gates the `packets` table; the `data_packet_count_*`
   columns figure 4 reads are filled whenever the sweep YAML has `pcap: true`, so the message sent the
   operator to a flag that does not control the figure. Text is now
   `no packet-capture data for run N (pcap: false in the sweep YAML, or capture_ok = 0 on every trial)`,
   with a code comment recording why. The other empty-fig4 branch (`no trials at 0% per-direction loss ...
   (fig4 requires a lossless cell)`, taken when the run has capture data but no lossless cell) is unchanged.
   Test: `test_fig4_without_any_capture_data_says_so` now asserts the exact new string is among the axes texts
   and that no axes text mentions `capture_packets` (previously a `startswith` on the run-id prefix only, which
   would not have caught the stale parenthetical). Whole suite after the pass: `.venv/bin/pytest` -> 533 passed in 47 s.

## Gap fixes (cli-docs)

Completeness-critic gaps for area cli-docs, fixed 2026-09-20. Files touched: `pqbench/cli.py`,
`tests/test_cli.py`, `sweep.yaml`, `configs/sweeps/sweep-smoke.yaml`, `README.md`, `docs/DESIGN.md` (§11, §13.23, new
§13.27). Nothing outside the area was edited.

1. **Required kex groups fail loudly (SPEC §3.1).** New `cli.REQUIRED_KEX_CONFIGS = {"classical", "hybrid"}`.
   `determine_availability` raises `CliError(EXIT_CONFIG)` ("required kex config(s) unavailable in the linked
   provider: …; SPEC §3.1 … only pq_only may be skipped") when a *configured* `classical`/`hybrid` is not in
   `env.kex_available` — also on `--dry-run` (a plan that can never run is refused just as loudly), and only for
   groups actually in the grid (a classical-only YAML on a build without X25519MLKEM768 still runs). `pq_only`
   keeps the record-and-drop path (`kex dropped (unavailable in provider): pq_only` in `runs.notes`). The check
   runs before the sudo re-exec, before planning and before any `runs` row exists. `EnvChecker.check_core_binary`
   now emits FAIL (exit 1) with detail `REQUIRED kex configs unavailable in the linked provider: …` and a SPEC
   §3.1 hint line when classical/hybrid is missing, WARN (`optional configs unavailable (recorded and skipped)`)
   when only pq_only is, PASS otherwise. No Rust change: `config.rs` resolves groups from `ALL_KX_GROUPS` by
   codepoint at run time, so `cargo build` cannot decide availability; the existing `cargo test`
   `every_config_maps_to_an_available_group` plus check-env/sweep are the verification points — recorded in
   DESIGN §13.27 (and §11 sweep flow), README §2.1 row, §3 step 2, §8 bullet, §9 troubleshooting row, sweep.yaml
   `kex_configs` comment. `SweepPlanner` keeps its neutral drop-and-log behaviour; the policy lives in the CLI.
   Tests: `test_check_env_missing_required_kex_config_fails[hybrid|classical]`,
   `test_determine_availability_required_kex_missing_is_a_config_error` (both groups named when both missing,
   dry-run refused too, not-in-grid tolerated, pq_only still dropped),
   `test_sweep_refuses_when_required_kex_config_is_unavailable` (root branch: exit 2, no `plan:` line, no DB
   file, executor never built; user dry-run: exit 2; pq_only-only-missing run: exit 0). `_fake_core_and_certs`
   gained `unavailable_kex=`.
2. **`runs.capture_point` follows `pcap` (DESIGN §13.23).** `create_run` writes `CAPTURE_POINT_VETH_C`
   (`veth-c-post-qdisc`) when `config.pcap`, else `CAPTURE_POINT_NONE` (`'none'`) and appends
   `pcap=off (no tcpdump; packet-level trials columns NULL, pcap emulation guards off)` to `runs.notes`.
   `print_plan_summary` prints `pcap=… capture_packets=…`. Test
   `test_sweep_as_root_pcap_off_records_capture_point_none` (root branch with a `pcap: false` copy of the smoke
   YAML: `capture_point == 'none'`, note present, `plan:` line shows `pcap=False`, stored `sweep_config_json`
   agrees, executor config has `pcap is False`); `test_sweep_as_root_creates_run_and_wires_executor` now also
   asserts the default `veth-c-post-qdisc` + `pcap=True capture_packets=True`.
3. **YAML/README document the pcap/capture_packets split.** `sweep.yaml`: new `pcap: true` block (what it fills,
   which guards it arms, ~30 KB per trial / ~0.5 GB for the grid under `runs/<run_id>/pcaps/`, what `false` does
   incl. `capture_point = 'none'`), `capture_packets` comment rewritten as the SPEC §4.4 `packets`-table opt-in
   (~250,000 rows for the grid, requires `pcap: true`); the old "with false no tcpdump runs at all" sentence is
   gone. `configs/sweeps/sweep-smoke.yaml`: explicit `pcap: true` + corrected `capture_packets` comment. README: §3 gains a
   two-row key table with the disk footprint and the `capture_point`/notes effect of `pcap: false`, step 6 says
   "unless `pcap: false`", §7 outputs rows carry the footprint and the `capture_point` values, §8 gains a bullet.
   DESIGN §11 smoke block lists `pcap: true`. Both YAMLs load with the same values as before
   (`SweepConfig.to_json()` unchanged, so no stored run is affected). plots.py's annotation had already been
   corrected by the analysis area (grep for "capture_packets off": no hits).

Verification: `.venv/bin/pytest tests/` → 536 passed in 43 s (`tests/test_cli.py`: 67, five new);
`python -m pqbench sweep --config sweep.yaml --dry-run --seed 1` → `plan: 15000 trials … pcap=True
capture_packets=False`; same for `configs/sweeps/sweep-smoke.yaml` → `plan: 30 trials … pcap=True capture_packets=True`;
`python -m pqbench check-env --no-loopback` on this machine → `[PASS] pqbench-core list-groups OK` (all three
configs available with rustls 0.23.45 / aws-lc-rs 1.18.1), `check-env: OK (8 passed, 0 warnings, 2 skipped,
0 failed)`. Not verifiable here: a real provider build lacking X25519MLKEM768 (exercised through the fake core).

## Fixes (storage)

Five adversarially verified review findings (all minor) in `pqbench/storage/**` and `tests/test_storage.py`,
closed on 2026-09-20. Every fix stays inside the storage area; no caller outside `pqbench/storage/` and
`tests/test_storage.py` needed a change (grep of `pqbench/`, `tests/`, `docs/`, `README.md` for `.connection`,
`finish_run(`, `capture_issues`, `offered_groups`, `init_schema(`: only the documented call sites, all compatible).

1. **`models.py` — JSON tuple fields no longer explode a bare `str`.** `_coerce_fields` raises
   `TypeError("<Model>.<field> must be a sequence of items, not a bare str")` for a `str`, `bytes` or `bytearray`
   given to a `_JSON_FIELDS` field (`capture_issues="CAP_EMPTY"` used to become `('C','A','P',…)`); `None` still
   reads as `()` and any other iterable (list, iterator) is still coerced to a tuple. Wrapping instead of raising
   was rejected because `offered_groups="29"` would then be silently accepted as `("29",)`. Test
   `TestTrials::test_json_fields_reject_bare_strings`.
2. **`repository.py` — `init_schema` checks column compatibility and records a schema version.**
   `SCHEMA_VERSION = 1` (exported from `pqbench.storage`) is stamped into `PRAGMA user_version`. New
   `check_schema()` runs on first open (inside the private `_connection` accessor, so `analyse`/`list-runs`
   paths that never call `init_schema` are guarded too) and again at the end of `init_schema()`:
   every table that exists must have every column its model has (`PRAGMA table_info` via `table_columns()`
   versus `_TABLE_COLUMNS` = `column_names(model)`), otherwise `StorageError("database … has an incompatible
   schema (table 'trials' is missing columns client_json, …); …")`; tables that do not exist are skipped
   (`init_schema` creates them); extra columns are tolerated (`from_row` ignores them). `user_version` must be 0
   (never stamped — pre-stamp databases are indistinguishable from fresh ones, so the column check is the
   primary guard) or exactly `SCHEMA_VERSION`: above it → `"has schema version N, newer than this pqbench
   supports (M); upgrade pqbench …"`, any other non-zero value → `"has schema version N, this pqbench expects
   M; there is no automatic migration …"` (both versions named in each message). `init_schema` stamps
   `SCHEMA_VERSION` only when the current value is 0, after the column check passed, so a refused file is
   left untouched; a rejected connection is closed again (`is_open` False). `schema_version()` is the public
   reader. Tests: `test_init_schema_stamps_schema_version` (fresh DB → 1, idempotent re-run keeps it, a second
   repository sees it), `test_missing_tables_are_not_a_schema_error`, `test_older_schema_missing_column_is_refused`
   (hand-made DB from the packaged `schema.sql` minus `client_json`: `init_schema` and `list_runs` both raise
   naming `trials` and `client_json`, `user_version` stays 0), `test_newer_schema_version_is_refused`,
   `test_older_schema_version_is_refused` (monkeypatched `SCHEMA_VERSION + 1` refuses a v1 file naming both
   versions and leaves the stamp for the matching pqbench), `test_init_schema_is_idempotent_and_keeps_data`.
3. **`repository.py` — raw `sqlite3.Connection` is private.** The public `connection` property is gone; the
   accessor is `_connection` (SPEC §4.4: `ResultRepository` wraps all DB access). The one external use,
   `tests/test_storage.py` asserting `repo.connection.in_transaction`, now uses the new read-only
   `in_transaction: bool` property, which never opens a connection (asking a closed repository creates no
   file). `test_in_transaction_does_not_open_the_database` also asserts `not hasattr(repo, "connection")`.
   No other user of `.connection` exists in `pqbench/`, `tests/`, `docs/` or `README.md`.
4. **`repository.py` — `finish_run` accepts only final statuses.** New module constant
   `_FINAL_STATUSES = frozenset({"finished", "aborted"})`; `finish_run` validates against it and raises the
   same `StorageError` it already used for an unknown status (`"finish_run: invalid status 'running'; expected
   one of ['aborted', 'finished'] (only reopen_run returns a run to 'running')"`). `RUN_STATUSES` is kept as the
   mirror of the `runs.status` CHECK constraint (DESIGN §9.4: `finish_run` sets finished|aborted, `reopen_run`
   returns to running). Test `TestRuns::test_invalid_status_rejected` (`status="running"` raises and the row
   keeps `status='running'`, `finished_at NULL`).
5. **`schema.sql` — `capture_issues` comment corrected.** The `trials` comment now reads
   `capture_ok/pcap_path NULL when not captured; capture_issues always a JSON list ('[]' when none); use
   capture_ok IS NULL to find un-captured trials`, and `offered_groups` is documented as `JSON list, '[]' when
   unknown`. Storage behaviour is unchanged (`_to_db` always writes a JSON list; readers depend on it); DESIGN
   §9.2 carries the same text.

Verification: `.venv/bin/pytest -o addopts="" -q tests/test_storage.py` → `61 passed`;
`.venv/bin/pytest -o addopts="" -q -p no:cacheprovider tests/` → `537 passed in 38.37s` (536 before, plus
`test_older_schema_version_is_refused`); `.venv/bin/python -m compileall -q pqbench/storage` clean.

## W5 codenames + figure labels — implementation notes

Files: `pqbench/codenames.py`, `tests/test_codenames.py` (22 tests), `pqbench/analysis/plots.py`
(labels and colours only), `tests/test_analysis.py` (65 tests).

- `CODENAMES` is assembled from a private `_SPEC` tuple plus `profiles.KEX_GROUP_NAMES` /
  `KEX_CODEPOINTS`, then validated by `_validate_slot_order` (slots exactly 1..3 in iteration order,
  each config wearing its own `PALETTE_SLOTS` pair, key == `Codename.config`, every `KexConfig`
  covered in enum order). `Codename.__post_init__` rejects a bad hex spelling, slot, codepoint or an
  HTML description, so a future edit that cycles or re-ranks a colour fails at import.
- `plots.py`: `KEX_STYLE` colours are `CODENAMES[cfg].color_light`; markers stay `o, s, ^`.
  `_kex_label()` (used by `_series_label`, fig 3/4 bar labels and fig 5 row y-labels) returns
  `figure_label(kex)` and falls back to the raw name on `ValueError`. `_legend_columns` measures the
  legend with an Agg renderer because codename entries are wider than the old config names.
  CSV (`kex_group`), `CSV_HEADER`, `FIGURES`, `CsvRow`, `FigureOutput` and every `Plotter` signature
  are untouched.

### Deviations

- `as_json()` is annotated `dict[str, Any]` rather than the document's `dict[str, object]` (same
  runtime shape and key order; `Any` keeps the value usable by the dashboard builder without casts).
- `tests/test_analysis.py` grew from 57 to 65 tests (additive only): no existing assertion referenced
  legend or title text, so instead of updating assertions W5 added `TestCodenameLabels`, which pins
  the `KEX_STYLE` colours to the codename slots, the rendered legend entries of figures 1-4, the
  figure-3 bar colours, the figure-5 row labels, the "no figure prints `classical|hybrid|pq_only`"
  rule, the canonical CSV columns and the unknown-config fallback.

## W2 — dashboard core (`pqbench/dashboard/{__init__,data,server}.py`)

- `data.py`: `StateBuilder.build()` opens one read-only repository per build through the injected
  factory (`with` block, same thread), reads `latest_run_id`/`has_run`, `get_run`, `run_counts`,
  `fetch_profile_verifications`, `recent_trials`, `fetch_metric_rows(run_id, CELL_METRICS)` and
  `trials_started_since`, and never lets a database condition escape: `DatabaseMissingError` ->
  `db_state="missing"` (fresh run-less state), `DatabaseBusyError` -> `"busy"` and any other
  `StorageError`/`ValueError` -> `"error"`, both replaying the last good
  `run/progress/emulation/cells/bytes/feed` with a fresh `server` section.
- Percentiles come from `queries.summarize` only (numpy `method="linear"`); the packet histogram is
  counted with `collections.Counter` so its `trials` are exact integers. No average is computed
  anywhere, and every NaN/inf is mapped to `null` before serialisation (`allow_nan=False`).
- `server.py`: `StateCache.get()` serialises building under one lock (one build per
  `refresh_seconds` however many tabs poll); `DashboardServer` binds a `ThreadingHTTPServer`
  (`allow_reuse_address`, `daemon_threads`) in a daemon thread, serves `/`, `/index.html`,
  `/api/state`, `/healthz`, answers 404 JSON elsewhere and 405 for non-GET/HEAD, sends
  `Content-Length`, `Cache-Control: no-store` and `X-Content-Type-Options: nosniff` on every
  response, and routes the access log to `LOG.debug`.

### Deviations

- `DashboardState`'s field holding the chart-B list is named `byte_stats`, not `bytes`: a dataclass
  field called `bytes` shadows the builtin inside the class body. The JSON key is `"bytes"`, as §4.3
  requires (`to_json()` maps it).
- Added one value object beyond the §4.3 list, `PacketBin(count, trials)`, for `packet_hist`
  entries, plus `DashboardState.unavailable()` / `.with_server()` constructors and a
  `StateCache.builds` counter (all additive).
- `n_captured` is the number of rows with a truthy `capture_ok`; `wire_bytes_p50`,
  `data_packets_p50` and `packet_hist` are computed from those rows that additionally have both
  needed columns, so `sum(packet_hist[].trials) == n_captured` whenever the pcap columns are filled
  (always, in practice) and is never inflated by rounding.
- `environment_json` / `cert_profiles_json` that are not valid JSON objects are logged at DEBUG and
  treated as absent (the documented availability fallbacks then apply) instead of turning the whole
  build into `db_state="error"`; a malformed `sweep_config_json` is still an error, since the plan
  size depends on it.
- `serve_forever` polls every `SHUTDOWN_POLL_S = 0.1` s so `stop()` (and Ctrl-C) returns promptly
  instead of after the stdlib's 0.5 s.
- `tests/test_dashboard_server.py` uses `page_path()` when `static/index.html` is present (W3) and a
  small stub page carrying the same `<title>`/`pqbench · live` markers otherwise, so the module is
  green both before and after the page lands — no integrator swap needed. No fake repository was
  needed: W1's storage methods were already importable.

## W3 — the page (`pqbench/dashboard/static/index.html`, `tests/test_dashboard_page.py`)

Built exactly per DASHBOARD-DESIGN §8 against the §4.3 schema: header / hero tiles / legend chips /
emulation table / one filter row / chart A (lines + p25–p75 band, crosshair, direct end labels with
leader lines) / chart B (grouped columns, pooled over every network condition) / chart C (three
small multiples on one shared share-of-trials scale) / feed / footer, a table twin and a tooltip per
chart, `textContent` only, no external resource, no average anywhere.

### Deviations

- **§8.3's `matchMedia("(prefers-color-scheme: dark)")` contradicts §8.4's "`prefers-color-scheme:
  dark` appears exactly once".** Resolved in favour of §8.4: the CSS exposes `--is-dark` (`0` on
  `:root`, `1` in both dark scopes) and the script reads that computed token to pick
  `color_dark`/`color_light`, so the dark query string exists only in the stylesheet. Re-rendering on
  an OS theme switch listens on `matchMedia("(prefers-color-scheme: light)")`, which fires on any
  switch between the two.
- **The dark steps are declared twice** — inside `@media (prefers-color-scheme: dark)` scoped to
  `:root:where(:not([data-theme="light"]))`, and again on `:root[data-theme="dark"]` — as
  the `dataviz` skill's `references/palette.md` ("How to use these values" — an external design
  reference, not a file in this repository) prescribes, so an explicit theme wins
  in both directions. `?theme=dark` / `?theme=light` stamps `data-theme` on the root element on load
  and is otherwise inert; it is the QA screenshot hook (headless Chrome cannot easily emulate
  `prefers-color-scheme`). Additive to §8, which specifies no toggle and none is offered in the UI.
- **`?demo=1` renders a built-in sample state** (shaped exactly like §4.3) without fetching — the
  page's self-test, since no browser is available to W3. Additive.
- **The four filter controls live in the static markup** (`#f-loss`, `#f-cert`, `#f-depth`, plus a
  `hidden` `#f-jitter` inside `#f-jitter-label`) instead of being created by the script, because
  §8.4 requires those ids to be present exactly once in the parsed file. Options are filled in place
  per poll, so the selection and the keyboard focus survive a refresh; the jitter control is
  unhidden only when more than one jitter value is present.
- **`[hidden] { display: none !important; }`** is declared in author origin: the id-level
  `display: grid` / `display: flex` rules would otherwise beat the user-agent `[hidden]` rule, and
  every section is shown or hidden through that flag.
- `font-variant-numeric: tabular-nums` is scoped to `table` and `svg text.tick` only (tables and
  axis ticks), per the palette's typeface rule; column cap labels and tooltip values use
  proportional figures.
- `.table-view` carries its own CSS rule (the twin container of every chart), and the database state
  (`busy` / `error` / `missing`) is surfaced beside the refresh stamp in `#last-refresh` as an icon
  plus a word, never colour alone.
- `tests/test_dashboard_page.py` adds a bracket-balance pass over the inline script
  (`JsBalanceCheck`) — the only syntax guard available without a JavaScript engine — plus the §8.4
  checks, the theme-scope checks and a key cross-check against `pqbench.codenames`.

## W4 — demo writer, `pqbench watch` CLI, docs (`pqbench/dashboard/demo.py`, `pqbench/cli.py`)

- `DemoWriter` writes only through `ResultRepository` (`init_schema`, `create_run`, `insert_trial`
  per trial with its own commit, `insert_profile_verification`, `finish_run`); rows are built with a
  local `_construct` helper, the `sweep.py` pattern, so an additive model change cannot break it.
- The plan is `SweepPlanner(config, every kex, every cert).plan(seed)`, so block order, shuffling and
  warm-up placement are the real executor's; the block in the middle of the plan's block order
  (`blocks[len(blocks) // 2]`, only with >= 3 blocks) is the one whose RTT verification fails, and
  the demo deliberately keeps going past it.
- `pqbench watch` is wired after `list-runs`, is absent from `ROOT_REQUIRED` and refuses to run as
  root; `--db` may point at a file that does not exist yet (the page then says "waiting for sweep to
  start"), `--demo` refuses an existing `--db` and, without `--db`, writes into
  `tempfile.mkdtemp(prefix="pqbench-demo-")/demo.db`, removed in the `finally` block.
- `Makefile`: `watch` (`DB=`, `PORT=`, default 8787) and `watch-demo`, both in `help`.
  `pyproject.toml`: `"pqbench.dashboard" = ["static/index.html"]`. `README.md`: new §3.2 "Watching a
  run live", the codename table in §6, the Makefile sentence in §7 and one bullet in the intro.
  `docs/DESIGN.md`: decision 28 verbatim from DASHBOARD-DESIGN §11.

### Deviations

- **`ResultRepository` is not thread-safe** (one sqlite connection, `check_same_thread` left at its
  default), so every repository call of `DemoWriter` happens in the thread that drives the stepping:
  `start()`'s daemon thread creates the run, steps, performs the `finish_run("aborted",
  notes_append="demo stopped")` of an interrupted run and closes the connection in its `finally`.
  `stop()` therefore only sets the event and joins (it does the abort itself only when no thread was
  ever started), and `close()` leaves the repository alone if the thread is somehow still alive.
  §6 attributes the abort to `stop()`; the observable contract (status `aborted`, notes ending with
  `demo stopped` once `stop()` returns) is unchanged.
- **`finish_run("finished")` happens on the `step()` that writes the last trial**, not on the
  following call that returns `False` (§6 is ambiguous: "False when the plan is exhausted
  (finish_run is called once at that point)"). `run_all()` therefore leaves the run `finished`
  without a trailing no-op step, and a `--demo --once` state shows `status == "finished"`.
- **Values §6 leaves open**: `server_total_ns = 0.60 * handshake_ns`, `syn_to_synack_ns =
  tcp_connect_ns`, `rtt_min/avg/max/mdev/p95` derived from the median as median −0.05 / +0.02 / +0.6
  / 0.08 / +0.3, `ping_loss_pct` from the drawn replies, `loss_probe_sent = 1000`
  (`sweep.LOSS_PROBE_COUNT`), `initcwnd = 10`. A failed trial keeps the columns that are not
  handshake measurements (`started_at`, `wall_clock_ns`, `sni`, `client_tcpi_*`, `netem_*`, the
  capture columns) and nulls `*_ns` timings, every `bytes_*`, `client_hello_bytes`,
  `server_flight_bytes`, `peer_cert_chain_bytes`, `cert_chain_len`, `tls_version`, `cipher_suite`
  and `handshake_kind`.
- **The banner's bracketed phrase reuses `server.message`** for the run-less states, so it reads
  `[database has no runs yet]` / `[run 5 not found]` where §7 writes `[no runs yet]`; the missing-file
  case is still the short `[waiting for sweep to start]` (the path is already on the same line).
- **Additive CLI validation**: `--demo-rate <= 0` is a usage error (exit 2), and `--host` outside
  `{127.0.0.1, localhost, ::1, [::1]}` prints the unauthenticated-API warning to stderr.

## Dashboard fixes (demo-cli-docs)

Review findings on `pqbench watch`, the demo writer and the dashboard docs, all applied in
`pqbench/cli.py` / `pqbench/dashboard/demo.py` (no change to `pqbench/dashboard/server.py`).

- **A busy or out-of-range `--port` is exit 2, not a traceback** (DASHBOARD-DESIGN.md §7: "usage
  errors are `CliError(..., EXIT_CONFIG)`"). `--port` is now validated beside `--refresh` and
  `--demo-rate` against the new `WATCH_MAX_PORT = 65535` constant, so an out-of-range value cannot
  reach `socket.bind()` (where it raised `OverflowError`, which is not an `OSError`), and the
  `server.start()` call is wrapped so every bind failure becomes
  `cannot serve on HOST:PORT: … (another pqbench watch already running? pass --port 0 or another
  port)` with exit 2. The wrap catches `OSError`, so `EADDRINUSE` (the second `pqbench watch`, the
  ordinary mistake, since `--port` defaults to the fixed `8787`), `PermissionError` on a privileged
  port and `socket.gaierror` on an unresolvable `--host` are all covered. The validated `port` (not
  `int(args.port)`) is what `DashboardServer` and the message use, so they cannot drift.
  `server.py` needs nothing: on a failed bind the `self._httpd` assignment never completes, so it
  stays `None` and the `finally: server.stop()` is already a no-op via the `httpd is None` guard.
- **`watch --demo-config` goes through `load_sweep_config()`**, like `sweep --config`, instead of
  calling `SweepConfig.load` directly: a missing file or an invalid YAML (unknown key, bad value) is
  now exit 2 with a sentence instead of a `FileNotFoundError` / `ValueError` traceback with exit 1.
  The shared helper's wording ("sweep config not found: PATH" / "invalid sweep config PATH: …") is
  kept as-is — it names the offending path, and `--demo-config` really is a sweep YAML — rather than
  wrapping it once more per flag. Still open and deliberately out of scope: `load_sweep_config` does
  not catch `yaml.YAMLError` (it subclasses `Exception`, not `ValueError`), so *syntactically*
  malformed YAML exits 1 for every caller, `sweep --config` included; closing that belongs in the
  helper, together with the `sweep` path's own regression test.
- **`DemoWriter`'s determinism claim is narrowed to what holds.** The module docstring promised
  byte-identical rows for a given `seed`, but `runs.started_at` / `finished_at`,
  `profile_verifications.verified_at`, `trials.started_at` and the `captured_at` inside
  `runs.environment_json` come from the injectable `clock` (default `time.time`). It now says that
  every *measured* value is a function of `seed` and that a clock (`TickingClock`) must be injected
  for identical rows — which is exactly what the tests do. `time.time` stays the default on purpose:
  `pqbench watch --demo` renders these timestamps on the page, so deriving them from a fabricated
  seeded epoch would make the dashboard show wrong times.
- **Tests** (`tests/test_cli.py`, beside the existing `watch` cases): `--port 70000` and `--port -1`
  exit 2 naming the range; a loopback socket bound and listening on a kernel-chosen port makes
  `watch --db <missing> --port <that> --exit-after 0.3` exit 2 with the `host:port` in the message;
  `watch --demo --once --demo-config <missing>.yaml` and `--demo-config <unknown key>.yaml` exit 2.
  `docs/DASHBOARD-DESIGN.md` §7's `--port` and `--demo` rows record both exit-2 behaviours.

## Dashboard fixes (page)

Review fixes applied to `pqbench/dashboard/static/index.html` and
`tests/test_dashboard_page.py` only (the page area). No browser or JS engine exists in this
environment, so the page was re-verified by the document-level suite (`tests/test_dashboard_page.py`,
bracket balance included) and by reading; **the `docs/qa/*.png` frames still show the pre-fix page
and need re-shooting** (04-chartB-crop, 16b-hover-chartB-crop, 11-dark-full, 13-selftest-demo,
07-table-views, 09-tables-overflow-metrics, 02-light-1440-full, 12-light-900, 14-empty-waiting,
19-fetch-error-header, 18-running-t2, 03-chartA-crop, 05-chartC-crop).

### Marks and labels

- **Chart B cap labels no longer collide.** `colW` saturates at 24px, so the column pitch is fixed
  at 26px while `fmt.bytes` labels are ~38px: the old `groups.length * series.length <= 12` gate
  could never hold. The gate is now measured — `estTextPx()` (a per-character advance for the 11px
  svg face, because the chart SVG is built detached, where `getComputedTextLength()` returns 0)
  against the real pitch — and degrades `all` -> `peak` (one label per group, on its tallest column,
  whose overhang falls over empty space rather than over a neighbour's bar) -> `none`. The label is
  clamped into its group band so it cannot drift into the next group. Every value stays in the
  per-column tooltip and the table twin in all three modes.
- **Chart B group labels degrade too** (they could run together from six groups up): one line, then
  cert over depth on two lines truncated to the band, then every second or third group. The full
  group name stays in the tooltip, the hit target's `aria-label` and the table's `group` column.
- **Chart A end labels are drawn only for a series that draws a line** (`points.length > 1`). A
  single measured RTT put every point mid-plot, so the leader lines were the only line-shaped marks
  in the chart and read as three falling series — the normal state for the first minutes of a sweep.
  `margin.right` stays at 86 so the plot does not re-lay-out when the second RTT block reports.
- **Chart C carries one legend, not two.** The shared bottom `keysRow` is gone; each small multiple
  is a single-series facet already direct-labelled by the swatch + codename in its `<h3>`. Charts A
  and B, the real overlays, keep theirs.
- **Chart C small multiples are no longer magnified ~3x below 900px.** `smStacked()` mirrors the one
  stylesheet breakpoint (`SM_STACK_QUERY`) so the viewBox equals the painted width. Measuring the
  panel is not an option: panels are built detached and `mountTwins` hides the chart node while the
  table twin is up.
- **A hovered column lifts in both themes.** `liftMark`/`dropMark` apply `filter: brightness(1.14)`
  instead of `fill-opacity`, which blended toward `--surface` and therefore *darkened* the mark in
  dark mode.

### Axes, units and numbers

- **One precision per axis and per table column** (`axisDigits`/`axisFmt`: the fewest decimals, 0-2,
  at which every value of that axis prints exactly). Chart A's y ladder reads `0 / 100 / 200 / 300`
  instead of `300.0 … 0.00`, its x ladder `0 / 20 / 50 / 100 / 200`, and a fractional grid such as
  `[0, 2.5, 5]` still gets the decimal it needs. Applied to chart A's two axes and table twin, chart
  C's share axis (where a flat histogram printed two ticks as `0`), and the feed's `RTT (ms)` /
  `handshake (ms)` and the emulation table's configured/measured columns. `fmt.msNum` is unchanged
  and still serves standalone scalars (tooltips, header chips); chart B's byte axis keeps `fmt.int`.
- **Millisecond columns name their unit in the header**, cells stay unitless so `tabular-nums` keeps
  aligning: feed `RTT (ms)` / `handshake (ms)`, emulation `RTT configured (ms)` / `measured median
  (ms)` / `Δ (ms)` / `tolerance (ms)`. `bytes` and `packets` are already their own unit.
- **Hero sub-lines cannot orphan a unit.** `NBSP` binds `ms` / `%` to the number before it and
  `NBHY` closes the break in `warm-up`; the current-block line is the doc's terse form (`RTT 20 ms ·
  loss 0 % · jitter 0`) via a new `fmt.trim`, which drops trailing zeros without rounding a
  fractional loss or jitter profile away.

### Colour

- **`--good-text`** (light `#006300`, dark `#0ca30c`) is the palette's "delta up good (success text)"
  step, for success set as normal-size text where the 4.5:1 floor applies; `.verdict.pass` uses it
  (`--good` is 3.27:1 on the light surface). `--good` itself stays declared, unthemed, as the
  status palette's icon/mark step.
- **`#status-pill[data-status="running"]` no longer wears `--good`.** "In progress" is not a verdict;
  the pill inherits `--ink-2` and carries its state as `● running`. `aborted` keeps `--critical`.
- **The failures tile is ink when there is nothing to report** (§8.2 row 2: `--critical` only when
  `> 0`), so `.tile .value.good` is gone; the `✓` prefix and the "no failed trials" sub-line carry
  the pass state.
- **The new-row flash is chrome, not identity.** `tr.row-new` mixes 6 % of `--ink` instead of 14 % of
  `--s1`, so a fresh Osprey row no longer arrives wearing Sparrow's blue. `tr.row-fail` is now
  declared after `tr.row-new`, so a failing new row keeps its red tint through the 1.5 s fade.

### Layout, state and accessibility

- **`.chart-row` uses `minmax(0, 1fr)` at both widths** (the convention `#hero` and
  `.small-multiples` already follow). A bare `1fr` took an automatic minimum from chart A's
  16-column table twin, grew past its half share and pushed `#chart-b` off-screen with a 344px page
  scroll; now `.table-view { overflow-x: auto }` actually engages.
- **`<figcaption>` is the figure's own first child.** The `div.fig-head` wrapper is gone and
  `figure.card` is itself the two-column head row, so the markup conforms and each chart takes its
  accessible name from its caption.
- **An empty figure's table toggle is inert** (`disabled` + `aria-disabled`, greyed, no hover): the
  six empty paths never reach `mountTwins`, so the button had nothing behind it. `ui.tables` is left
  alone, so a transient empty poll cannot forget the reader's table-view choice.
- **The chart SVGs are `role="group"`, not `role="img"`.** A `role="img"` subtree is presentational,
  which hid the focusable per-mark buttons and their labels while leaving them in the tab order.
  Chart A's hit bands now also announce each series' p50, so keyboard focus reads what hover shows.
- **Chart A's hover bands tile the plot.** Midpoint ("Voronoi") bands replace the uniform
  `Math.max(24, bandWidth)` rects, which on an unevenly spaced linear axis collapsed the two
  leftmost bands onto each other (RTT 0 unreachable, and hovering it reported RTT 20's numbers) and
  left ~a quarter of the plot with no hover target. No minimum width is applied: widening a tiling
  band is exactly the overlap being fixed, and the narrowest band of the documented grid is ~24px.
- **The empty state tells its three causes apart**: `connecting to the pqbench watch server…` before
  the first poll, `✗ cannot reach the pqbench watch server` once a poll has failed, and `waiting for
  sweep to start` for `db_state == "missing"` and for an ok snapshot with no run (its
  `server.message` still renders below). A failed poll repaints only when no snapshot with a run is
  held, so a live dashboard keeps its last good state.
- **`#last-refresh` keeps `HH:MM:SS` in every state** (§8.2 row 1): the stamp comes from the
  snapshot's own `generated_at` (so header and footer agree), the db state rides after it as a
  suffix, and the reconnect countdown is prefixed with the last good stamp — the only evidence on
  the page that polling is still alive.
- **Swallowed failures are diagnosable.** `logError()` (guarded: `window.console` may be absent)
  reports a failed render and a failed state fetch, and the render message is also stashed on
  `#last-refresh`'s `title` and cleared on the next success. The graceful fallback and the backoff
  are unchanged.

### Deviations recorded rather than applied

- **The new-row class stays `row-new`, not §8.2 row 9's `new`.** `new` is a single generic word in a
  global stylesheet: any later `.new` (a badge, a chip, a future section) would collide with it, and
  `tr.new` reads as a tag state rather than a table-row modifier. `row-new` pairs with the existing
  `row-fail` of the same table, so the two feed-row modifiers share one prefix. Purely internal — no
  id, JSON key or signature changes — and the specified behaviour is unchanged: the class is applied
  to rows whose `trial_id` exceeds the previously seen maximum and removed 60 ms later, so
  `tbody tr { transition: background 1.5s ease; }` fades them back to the surface colour over 1.5 s.
  `tests/test_dashboard_page.py` pins the name.
- **`.verdict.pass` is `--good-text`, not §8.2 row 4's `--good`.** Same hue family, same status
  palette; the row's contract is "green for pass", and the themed text step is what meets the 4.5:1
  text floor on the light surface. The `✓ pass` / `✗ fail` / `… pending` icon-plus-word pairing is
  untouched.
- **Header units are parenthesised** (`handshake (ms)`) where §8.2 row 9 writes `handshake ms`, to
  match the page's existing `RTT (ms)` column and `configured RTT (ms)` axis title. §8.2 row 9's
  list is already not literal header text (it writes `loss` where the table has always said
  `loss %`).
- **Three §8.2 rows now describe the old behaviour and need the matching wording** — they live in
  `docs/DASHBOARD-DESIGN.md`, which is the docs area, not this one: row 7's "direct value labels on
  the cap (`1.1 KB`) when `<= 12` columns" (now: one measured label on each group's tallest column,
  otherwise the tooltip and the table twin), the `empty-state` row (the connecting / unreachable
  copy alongside the missing one), and row 8's chart C legend (per-panel direct labels only).

## Dashboard fixes (core)

Four confirmed findings against `pqbench/dashboard/{data,server}.py`, all four applied. The area's
files are `pqbench/dashboard/data.py`, `pqbench/dashboard/server.py` and their tests; one of the
fixes needed a new read method in `pqbench/storage/repository.py` (the only module allowed to hold
SQL), and three stale or now-inaccurate claims in `docs/DASHBOARD-DESIGN.md` were corrected with it.

- **The planner is built once per run, not once per refresh.** `StateBuilder._build_from` rebuilt
  `SweepPlanner(config, *_availability(run, config))` on every poll, and the planner's constructor
  logs one WARNING per dropped kex config / cert profile — at `configure_logging(0)`'s default level,
  so an open tab printed `kex config 'pq_only' is not available ...; dropped from the grid` every
  2 s forever, and `watch --once` mixed it into stderr next to the JSON. The planner is now memoised
  on the builder (`_planner_cache`, instance state — no module-level mutable state) under the key
  `(run_id, sweep_config_json, environment_json, cert_profiles_json)`, so switching `--run-id`,
  rolling to a new latest run, or a config/availability rewrite mid-sweep rebuilds it and warns once
  more for the new grid, while a plain refresh reuses it. The logger is deliberately **not**
  silenced: that would also swallow `SweepPlanner`'s `_LOG.error("no requested kex config is
  available", ...)` and would race with an in-process sweep writing to the same logger. Reuse is safe
  because the dashboard never calls `planner.plan()` — nothing in the instance is mutated.
  Measured: `watch --db nopq.db --port 8799 --refresh 0.5 --exit-after 6` polled 8 times now prints
  the warning **once** (was once per poll), with `dropped_kex == ["pq_only"]` and
  `planned_total == 8` unchanged on every one of the 8 payloads.
- **A payload is stamped when its build finishes.** `StateCache.get()` took `now` before the build
  and stored it as `_built_at` afterwards, charging the build's own duration against the payload's
  TTL. With `open_read_only`'s retry ladder a locked database costs ~8.7 s, far past the 2 s default
  interval, so the payload was born expired and every thread queued on the cache lock ran its own
  full build (8.7 s, 17.4 s, 26.0 s for three tabs). The stamp is now taken after the build, for the
  fallback payload as well, so a thread that waited out someone else's build finds it fresh and
  returns at once: the worst case is one build however many tabs poll. `now` is unchanged as the
  reading for the freshness comparison. The deliberate consequence — a payload can be
  `refresh_seconds` **plus one build** old — is written into `StateCache`'s and `get()`'s docstrings.
  No busy cool-down was added: after this fix a locked writer is already probed at most once per
  `refresh_seconds`, which is what §2.1/§5 specify, and a cool-down would make a `db_state="busy"`
  page stay stale longer than `server.refresh_seconds` tells it to expect.
- **`build()` really never raises for a database condition.** It caught only
  `(StorageError, ValueError)`, but `SweepConfig.from_json` ends in `cls(**data)`, so a stored config
  carrying a key this version does not know (a newer pqbench, a hand-edited or foreign DB) raised
  `TypeError` straight out of `build()` — `watch --once` exited 1 with a traceback, and under the
  server `StateCache`'s broad `except` fell back to `DashboardState.unavailable`, blanking a page
  that had a perfectly good held snapshot. A final `except Exception` clause now routes anything
  unexpected through the same `self._held("error", ...)` path with `f"{type(exc).__name__}: {exc}"`
  as the message and `LOG.exception` keeping the traceback in the log. The specific
  `(StorageError, ValueError)` clause is kept ahead of it so those keep the plain `message=str(exc)`
  that §4.1 documents and existing tests pin; `DatabaseMissingError` / `DatabaseBusyError` keep their
  `missing` / `busy` states. Measured: `watch --db badcfg.db --once` now exits 0 and prints a
  `db_state="error"` state whose message names the offending key.
  `SweepConfig.from_json` itself was left alone — a config that cannot be read is a dashboard
  condition, and widening the catch at the boundary covers the `AttributeError` and `KeyError`
  shapes a foreign `rtt_tolerance` produces too, without changing what the sweep does on load.
- **One build is one read transaction.** The six reads of a build were separate statements, and
  `sqlite3` opens no transaction for a SELECT, so the sections of one supposedly immutable snapshot
  could count different points in time while the sweep committed trials between them (observed:
  `measured_done = 75` next to `sum(cell.n) = 76`). `ResultRepository.read_snapshot()` is a new
  re-entrant, **rollback-only** `BEGIN DEFERRED` context manager (in the repository, where the SQL
  belongs) and `_build_from` wraps exactly the six reads in it. `BEGIN DEFERRED` takes no lock until
  the first read, so opening a snapshot cannot itself hit SQLITE_BUSY and `_execute_read`'s busy
  retries still apply inside it; it never commits, so a `mode=ro` repository stays read-only and
  leaves no journal sidecar; a pending write transaction is refused with `StorageError`. Because the
  journal mode is `DELETE`, a held read transaction blocks the writer's commit, so `SweepConfig
  .from_json` and the planner deliberately stay **outside** the block — only the reads are inside.
  Measured: 200 `/api/state` requests from 8 threads against a `--demo --demo-rate 60` writer, zero
  mismatches between `progress.measured_done` and `sum(cell.n)`, no errors, exit 0.

### Tests

`760 passed` (`.venv/bin/pytest -o addopts="" -q -p no:cacheprovider tests/`). New regressions:

- `tests/test_dashboard_data.py`: the planner warns once across three builds (and keeps reporting
  `dropped_kex`/`kex_configs` correctly on each); a selector that switches between two runs warns
  three times, pinning the memo key; a foreign `sweep_config_json` is a `db_state="error"` state both
  with and without a previous render (the held run/progress/cells/feed are asserted identical); and a
  `_SnapshotSpy` factory asserts the six reads all ran inside exactly one `read_snapshot` block while
  `latest_run_id` (the selector) ran outside it.
- `tests/test_dashboard_server.py`: `_SlowBuilder` advances the injected ticker by 5 s during a build
  with `refresh_seconds=2.0` and the payload must still be fresh afterwards; three real threads
  behind a 0.3 s sleeping build must cost one build and return the same object.
- `tests/test_storage.py::TestReadSnapshot`: a writer thread's commit is held off while a snapshot is
  open and lands the moment it closes; the block leaves no transaction and no sidecar; nesting is a
  no-op; an exception inside still rolls back; a pending write is refused; a missing database still
  raises `DatabaseMissingError`.

Both server tests and the planner test were confirmed to fail on the pre-fix code. The live
`measured_done` vs `sum(cell.n)` race did not reproduce in a 200-request run without the snapshot
either — it is a narrow window — so the structural invariant is what the unit tests pin.

### Documentation corrected

`docs/DASHBOARD-DESIGN.md`: §2.1 gains the `read_snapshot()` contract; §4.1's `build()` docstring now
states the catch-all behaviour and the `f"{type(exc).__name__}: {exc}"` message; the "reads performed
per build" paragraph says they run in one deferred transaction; and §4.2's stale "(its warnings go to
the `pqbench.sweep` logger, quiet by default)" — the premise of the first finding — is replaced by
the truth: they go to stderr at WARNING, which is why the planner is memoised per run.

## Chart A metric toggle

`pqbench/dashboard/static/index.html`, `tests/test_dashboard_page.py` and the chart-A row of
`docs/DASHBOARD-DESIGN.md` §8.2 only. The JSON API, `pqbench/dashboard/data.py` and every other
module are untouched: `cells[].handshake_ms` already carries `p25/p50/p75/p95`.

### Why

The effect this harness exists to measure is that a post-quantum handshake puts **more packets** on
the wire, so under loss it is likelier to lose one and wait out a ~200 ms retransmission timeout.
That cost lands in the **tail**, not the middle. Against the live demo at 1 % loss / 200 ms RTT the
medians are identical for all three configurations (~321 ms) while p95 is Sparrow 327 ms, Osprey
723 ms, Falcon 407 ms. Chart A plotted only `p50`, so the live page showed three lines exactly on
top of each other — see `docs/qa/22-chartA-median-loss1.png`, the "before" frame.

### The control

A `<label for="chart-a-metric">metric<select id="chart-a-metric">` with exactly two options,
`median (p50)` (default, previous behaviour) and `tail (p95)`, in **chart A's own header**, left of
its `table view` button. `figureShell(fig, caption, key, control)` now wraps both in
`<div class="fig-tools">` (grid area 1 / 2, the cell the toggle used to hold alone); the
`<figcaption>` stays a direct child of the `<figure>`, which is what lets it name it. The choice
lives in `ui.metrics.a` beside `ui.filters`, so it survives the two-second re-render, and
`?metric=p50|p95` seeds it on load, mirroring the existing `?theme=` hook — that hook is also how a
headless screenshot, which cannot click, reaches tail mode.

Because the header is rebuilt on every poll, the shell now remembers `document.activeElement.id`
across the rebuild and hands the focus back if the element reappears inside that figure. Without it
the select is not keyboard-operable at all: each arrow key fires `change` → `rerender()` → a brand
new, unfocused `<select>`.

### What follows the selection

`METRIC_A` is one descriptor per metric (`key`, `option`, `caption`, `axis`, `aria`, `tip`, `band`,
`hint`), so no string can disagree with the marks: figure caption, y-axis title, svg `aria-label`,
tooltip header and the crosshair band's `aria-label` all read from the selected row. `renderChartA`
stores the selected percentile on each point as `value` and draws the line, the markers, the direct
end labels, the hit-band readout and the tooltip rows from it.

- **The p25-p75 band is drawn in median mode only.** Hung around a p95 line it would claim a spread
  the line is not inside; no substitute band is invented (the quantiles stay in the table twin).
- **`yMax` covers exactly what is drawn**: the plotted value always, `p75` only while the band is.
- **A cell without the selected percentile is skipped** exactly as a null `p50` always was, and a
  series left with no point drops out of the chart rather than drawing a break.
- **The hover/crosshair tiling is untouched** (midpoint-to-midpoint bands, the earlier fix); only
  the value read inside it changed.
- **The table twin keeps every quantile in both modes** — `p25/p50/p75/p95/n` per codename — so the
  switch stays auditable; the unit and the marker ride in the header
  (`Sparrow p95 (ms, plotted)`), never in the cells.
- **Tail mode adds one muted `.fig-hint` line** under the figure: the tail is where a lost packet
  turns into a retransmission timeout, so the configurations that put more packets on the wire
  diverge there even when their medians agree. It is carried by the p95 descriptor alone, so it can
  never be read as a caption for the median chart.

### The anti-pattern this had to clear

The `dataviz` skill's `anti-patterns.md` (external, not a file in this repository): *"Bad: per-chart filters, or filters inside a chart card. Good: one
filter row above everything it scopes; all charts re-render against the same slice."* The rule is
about the **data slice**: a per-card filter desynchronises the cards, so two charts on one screen
answer about different data. This control changes no slice — the `loss / cert / depth / jitter` row
above still scopes charts A and C identically, and chart B stays pooled. It selects which measured
quantity **one figure** draws, which is the same class of thing as that figure's `table view`
button, and it sits with it. Hoisting it into the global row would be the actual error: charts B
(median bytes) and C (packet-count shares) have no percentile to choose, so the row would promise a
scope it does not have. The other rules the change touches are kept: tooltips still never gate a
value (both percentiles are in the table twin), direct labels stay sparing (line ends only), the
grid stays a solid hairline, and text never wears a series colour.

### Verification

`768 passed` (`.venv/bin/pytest -o addopts="" -q -p no:cacheprovider tests/`; 760 before, 8 new
page assertions). New tests: the control's id, its `<label for>` and both option labels; the
default and the `?metric=` seed; that both descriptors declare every field and that the p95 strings
exist; that the line/markers/labels/tooltip read `point.value` and no longer `p50`; that the band
and `yMax` are median-gated; that the table twin keeps `p25/p50/p75/p95` with the unit and the
plotted marker in the header; that the tail note is p95-only; and that the filter row markup
carries no metric control. The existing assertions (required ids, DOM order, no external URLs, no
`\bmeans?\b`, `textContent`-only, one `role: "group"` per chart, the crosshair tiling) are unchanged
and still pass.

Rendered and read, not only asserted — Windows Chrome headless against `pqbench watch --demo` on
port 8795, 1440×1200, `?theme=light`:

| frame | what it shows |
|---|---|
| `docs/qa/20-chartA-median-loss0.png` | default view, unchanged: `median handshake time vs configured RTT`, band, `metric [median (p50)]` beside `table view` |
| `docs/qa/21-chartA-tail-loss0.png` | `?metric=p95` on the built-in demo grid at its default `loss 0.0 %` filter: caption, y-axis title and hint switch, band gone — but the three series still overlap, which is correct (no loss, no retransmits) |
| `docs/qa/22-chartA-median-loss1.png` | 1 % loss, median: three lines exactly on top of each other, end labels stacked on leader lines, y ladder to 300 — the problem this change fixes |
| `docs/qa/23-chartA-tail-loss1.png` | 1 % loss, tail: the three series separate hard (Osprey ~718 ms, Sparrow ~544 ms, Falcon ~328 ms at RTT 200), y ladder to 600+, end labels far apart, no band, hint line present |
| `docs/qa/24-chartA-tail-760.png` | 760 px wide: caption and `.fig-tools` still share one header line, the hint wraps to two lines |

There is **no URL hook for the loss filter** and `--screenshot` cannot click, so the 1 % frames were
not taken by driving the control. They come from a second demo server started with
`--demo-config` on a grid whose only loss is 1 % (`losses_pct: [1]`, 5 RTTs × 3 kex × 1 cert × 60
repetitions = 900 trials at `--demo-rate 25`), which makes 1 % the smallest loss present and
therefore the page's own default filter selection. Same page, same generator, no data massaging;
the config is a throwaway under the session scratchpad, not a repository file.

## Chart B axis title corrected (application bytes vs wire bytes)

Found 2026-09-20 while explaining the chart to the user against live demo data.
Chart B plots `bytes_total_p50` (the Rust `CountingStream`'s application-level TLS byte
count, c2s + s2c) but its y-axis title read "median bytes on the wire per handshake".
Wire bytes are a different, larger number: `wire_bytes_p50` adds TCP/IP/Ethernet framing
and is taken from the pcap. On the live demo the two differ by roughly 600-900 B per
handshake (Osprey, mldsa44 depth 1: 9,273 B plotted vs 10,131 B on the wire), and the
chart's own direct labels ("3.2 KB", "9.1 KB") matched the application figure, proving
the bars were never wire bytes.

Two independent QA reviewers raised exactly this; both findings were REFUTED by the
adversarial verify stage, which was wrong. The verifiers appear to have accepted the
axis title as the specification of intent rather than checking which field the render
function reads. Noted here because it is a verification-stage failure mode, not just a
label typo: a claim of the form "the label disagrees with the data" must be settled by
reading the field the code plots, not by reading the label.

Fix (labels only, no data or API change): y-axis title is now "median TLS handshake bytes
(client + server)"; the tooltip's plotted row is "TLS total (plotted)" beside the existing
"wire (captured)" row; the table twin's headers carry units and mark the plotted column
("TLS total (B, plotted)", "wire (B, captured)"). Full suite green at 768 tests.

## RTT verification: ping's reply lines are quantised (median below minimum)

Found 2026-09-20 in the first real smoke run (`smoke.db`, run 1), by reading
`profile_verifications` rather than the verdicts.

`RttVerifier.parse` read one ping burst through two parsers at two precisions:
`REPLY_RE` over the per-reply `time=` lines fed `rtt_median_ms` / `rtt_p95_ms`, while
`RTT_RE` over the `rtt min/avg/max/mdev` summary line fed `rtt_min/avg/max/mdev_ms`.
iputils (`ping_common.c`) reduces the decimals it *prints* as the RTT grows — 3 dp below
1 ms, 2 dp below ~10 ms, 1 dp below ~100 ms, whole milliseconds above it — while the
summary keeps 3 dp always. The three real captures from the smoke run show it:

| configured | reply lines | summary min/avg/max | stored median / p95 (before) |
|---|---|---|---|
| 0 ms | `time=0.606 ms` (3 dp) | 0.026/0.071/0.606 | 0.0325 / 0.1063 |
| 20 ms | `time=20.1 ms` (1 dp) | 20.061/20.138/20.261 | 20.1 / 20.205 |
| 100 ms | `time=100 ms` (0 dp) | 100.057/100.126/100.228 | **100.0 / 100.0** |

A median below the minimum is arithmetically impossible, and the default grid
(`latencies_ms: [0, 20, 50, 100, 200]`) would have carried the artefact in 10 of its 25
profile blocks. The verdicts were never in danger: the tolerance is `max(2 ms, 10 %)`,
10 ms at 100 ms and 20 ms at 200 ms, 10-20x the 1 ms quantisation.

Fix (DESIGN §13.29), all inside `RttVerifier.parse` plus one display change per surface:

* `REPLY_RE` gained a `frac` group, so the number of decimals **as printed** is parsed;
  `_reply_quantum_ms` maps it to the quantum (0 dp → 1.0, 1 dp → 0.1, 2 dp → 0.01,
  3 dp → 0.001 ms) and takes the *coarsest* line of a mixed burst (a burst straddling
  100 ms prints both `99.9` and `100`). It is never inferred from the configured RTT.
* The summary line stays the authority for `min/avg/max/mdev` (full 3 dp, untouched).
* The reply-line order statistics are **projected onto `[min_ms, max_ms]`** (`_project`).
  The projection moves a value by at most one quantum — every true sample lies within
  one quantum of its printed value, so `[min, max]` is never more than a quantum away
  from the quantised percentile — and it can only move a number *into* the range that was
  actually measured. `min <= median <= p95 <= max` therefore holds by construction
  (`RttMeasurement.order_statistics_consistent`), which is what the database promises.
* `RttMeasurement.quantum_ms` carries the resolution, `profile_verifications.rtt_quantum_ms`
  stores it (**`SCHEMA_VERSION` 1 → 2**, no migration; `check_schema` names the missing
  column on a v1 file and the stamp mismatch is refused separately — `smoke.db` must be
  regenerated), and `samples_ms` / `ping_output` still keep the raw quantised text.
* The `-q` fallback that used to store `avg` as the median and `max` as p95 is gone:
  with no reply lines there is no order statistic, so both are NaN (NULL in the database)
  and `verify()` compares the **mean**, saying "mean RTT ..." in the reason. The tolerance
  rule and the netem floor check are unchanged; every reason now ends with the
  reply-line resolution, e.g. `... (20/20 replies, min 100.057, p95 100.057, mdev 0.047,
  reply-line resolution 1 ms)`.
* Display: the CLI table has an `±res` column and a caption line saying the median/p95 are
  reply-line order statistics exact to ±res while `min` is the 3-dp summary figure; the
  dashboard's emulation section has a `reply res (ms)` column (`±1`, `±0.1`, `±0.001`) and a
  note under the table. Rows written before the column exists show `-` / `—`.

Also checked in the same code path, no change needed:

* **Loss is single-sourced.** `ping_loss_pct` and the `loss_probe_*` columns come from the
  `N packets transmitted, M received, P% packet loss` line only (`STATS_RE`); nothing derives
  loss from the reply lines, which are a partial record anyway (duplicates add a line without
  adding a reply — `+1 duplicates` with 19 received and 3 `time=` lines in the pipe fixture).
  `measure_loss` is `measure` with 1000 fast pings, so it inherits the reconciliation for free.
* **`MIN_REPLIES` is unaffected by quantisation**: it counts `received` from the summary line,
  not samples. The 20 identical `time=100 ms` replies are still 20 replies, so no re-run is
  triggered, and the median-based tolerance check remains sane because the projected median is
  a real measured value (100.057) instead of the impossible 100.0; the spread is still visible
  in `mdev` (0.047) even though the samples carry none. The threshold used to be written twice
  (`RttVerifier.MIN_REPLIES = 10` and `RttMeasurement.ok_replies`'s literal `10`); both now
  read the module constant `_MIN_REPLIES`.

Tests: `tests/test_netns.py` carries the three real captures (`PING_SUB_MS_REAL`,
`PING_20MS_REAL`, `PING_100MS_REAL`) verbatim from `smoke.db`, plus a 200 ms capture in the
same shape and a mixed-precision burst, and asserts the derived quantum, the consistency
invariant, the one-quantum bound on the projection, the unchanged verdicts, the no-summary
`elif samples:` fallback and the loss/`MIN_REPLIES` findings above. Suite green at 795.

## Loss probe: `ping -i` is not honoured when replies are in flight (full sweep aborted in seconds)

Symptom, on the first real sweep attempt:

```
WARNING pqbench.commands: timeout after 10.00s: ['ip','netns','exec','ns_client','ping','-n','-c','1000','-i','0.005','-W','2','10.0.0.2']
ERROR pqbench.sweep: sweep aborted: RTT_VERIFICATION_ERROR 20ms/0.5%: ping did not finish within 10.0 s
```

`configs/sweeps/sweep-smoke.yaml` has no loss profiles, so `RttVerifier.measure_loss` had never run before the
real grid's first `loss > 0` block.

### What `ping` actually does (measured here, iputils 20250605, WSL2 kernel 6.18)

`-i` is honoured only while nothing is outstanding. Once replies are arriving, the send loop
settles at `interval + ~4.8 ms` per packet — and that penalty is **flat in the RTT**, which is the
part worth remembering (the initial diagnosis assumed it grew with RTT):

| target RTT | `-i` | packets / elapsed | effective interval |
| --- | --- | --- | --- |
| 0 ms (loopback) | 5 ms | 200 / 0.995 s | 4.98 ms (honoured) |
| 27 ms | 5 ms | 400 / 3.91 s | 9.79 ms |
| 210 ms | 5 ms | 250 / 2.442 s | 9.77 ms |
| 363 ms | 5 ms | 235 / 2.303 s | 9.80 ms |
| 210 ms | 10 ms | 128 / 1.870 s | 14.6 ms |
| 210 ms | 100 ms | 24 / 2.324 s | ~97 ms (honoured) |

So the 1000-packet probe needs ~9.8 s of sending at every grid latency from 20 ms up, while
`timeout_s` budgeted `999 × 0.005 + 2·RTT + 2 + 3 ≈ 10.03 s`. It was never going to fit, and the
200 ms blocks were no worse than the 20 ms one — the interval penalty saturates.

Two further facts, both verified rather than assumed:

* `-w SECONDS` bounds the whole run *and* still prints the statistics: `-c 500 -i 0.005 -W 2 -w 2`
  to a 210 ms target returned in 2.00 s with `204 packets transmitted, 158 received, 22.549%
  packet loss` plus an intact `rtt min/avg/max/mdev` line and 158 reply lines. Exit status is 1
  when fewer than `-c` replies arrived, which `measure()` already treats as data.
* `-w` changes `-c`: with a deadline set, iputils' `pinger()` ignores `npackets`, so `-c` bounds
  *replies*, not sends. A 20 %-loss target answered `-c 200` with **250** transmitted. This is why
  the deadline is confined to the loss probe and the 20-ping RTT check still has no `-w`: its
  too-few-replies retry is written in terms of `count`.

### The fix

* `PingCommand.build(..., deadline_s=...)` appends `-w` before the target; `timeout_s(...,
  deadline_s=...)` returns `deadline + 3 s` and ignores count/interval/RTT entirely. Without a
  deadline the send phase is now `2 × (count−1) × (interval + 5 ms)` (`send_budget_s`) — the
  measured effective interval, doubled, because an idle-box measurement is not hour three of a
  sweep. The 200 ms RTT check goes from 7.30 s to 9.39 s (20 pings) / 10.02 s (23 pings at 5 %
  loss) against a measured need of ~2.4 s of sending plus ≤ 2 s of linger.
* `RttVerifier.LOSS_PROBE_DEADLINE_S = 12.0`, with the arithmetic in the `measure_loss` docstring:
  9.8 s for 1000 sends, ~10.9 s for the ~1108 sends the worst grid profile needs to collect 1000
  replies, ~1 s of slack. Worst case 20 × 12 s = 4 min of a ~3 h run; the old code intended 5 s
  per block, so the honest *added* cost is ≤ 2.3 min. `measure_loss` warns when the deadline
  truncated the burst and refuses a probe that transmitted nothing.
* Under a deadline, `measure()` no longer falls back to the synthetic `RttMeasurement(count, 0,
  100.0, …)` for unparsable exit-1 output: `count` is not what ping sent, so there is nothing
  honest to record and the error propagates to the caller.
* `SweepExecutor._loss_probe` runs the probe outside the RTT check's `try`. A `PqbenchError` there
  is logged as a warning, reported once through `progress`, and recorded as NULL `loss_probe_*`
  with the reason appended to `profile_verifications.reason` behind `sweep.LOSS_PROBE_UNAVAILABLE`.
  The sweep continues; `ok` remains the RTT verdict. `verify()` failures still abort.
* CLI emulation table: the loss-probe cell became `1.88%/1.99% n=640` (sample size shown, because
  the deadline may have truncated it) or `unavailable`, and the column widened to 20.

**No schema change — `SCHEMA_VERSION` stays 2**, so the 25-second smoke run does not have to be
redone. `reason` already exists as free text, and it is what distinguishes "no probe was due"
from "the probe failed, here is why"; both leave the `loss_probe_*` columns NULL.

### netem's own drop counters (checked, already stored)

No new work was needed here. `NetemController.read_counters()` parses `tc -n <ns> -s -j qdisc show
dev <veth>` for both egress ends, and `SweepExecutor._run_block` reads them immediately before and
immediately after **every trial**, storing the deltas as `trials.netem_pkts_c2s /
netem_drops_c2s / netem_pkts_s2c / netem_drops_s2c`; the dashboard sums them per profile into the
emulation table's `netem_drops`. Additionally, `netem.describe()["tc"]` — written into
`profile_verifications.netem_json` — is snapshotted *after* the RTT check and loss probe but
*before* the block's first trial, and netem is installed fresh on a `noqueue` device per block, so
those absolute `packets`/`drops` figures are already an exact, free measurement of the drops the
probe traffic itself suffered. A follow-up could therefore shorten or drop the ping loss probe and
read the loss cross-check straight off those counters; not done now — the priority was unblocking
the sweep, and the ping probe is the only end-to-end check that both netem instances drop.

Tests: `tests/test_netns.py` covers the `-w` argv and its value, both timeout branches, the
`send_budget_s` widening, a deadline-truncated probe (204/158, honest loss, warning), an
oversending lossy probe (210 sent for `-c 200`), a probe timeout / unparsable output raising, and a
zero-transmit probe. `tests/test_sweep.py` covers a downgraded probe (run finishes, row NULL +
reason, warning, progress line), an RTT failure still aborting with the probe never reached, a
truncated probe's honest `loss_probe_sent`, and `build_profile_verification`'s reason note.
`tests/test_cli.py` covers the three loss-probe cell shapes. Suite green at 807 (795 + 12).

## netem dropped 2-MSS super-packets (the per-packet loss was not per packet)

### The symptom, and why nothing caught it

`netem loss random p%` was believed to drop one *wire packet* with probability p. It did not: it
dropped one *skb*, and the sender was building skbs of **two** segments.

Evidence (measured on the live `results.db`, read-only):

* 400 trials with `netem_drops_s2c = 1` and `netem_drops_c2s = 0`. Of the 39 with a measurable
  first-pass sequence hole, **19 holes were 1.0 MSS and 20 were exactly 2.0 MSS** (independent
  re-measurement of the same slice with the new `cli.first_pass_gaps`; the original scan of 1200
  pcaps found 2.0-MSS holes x14 vs 1.0-MSS x7 in the s2c direction). Under independent per-packet
  loss a two-segment hole needs a *second* drop and should be ~p times **rarer**; at 1 % per
  direction it should be ~1 in 100 of the holes, not half of them.
* `net.ipv4.tcp_min_tso_segs = 2` on this kernel (6.18.33.2-microsoft-standard-WSL2).

Mechanism: `tcp_tso_autosize()` computes `segs = max(pacing_bytes / mss_now, min_tso_segs)` and
`tcp_tso_segs()` returns `min_t(u32, segs, sk->sk_gso_max_segs)`. With `min_tso_segs = 2` the
floor alone guarantees two segments per skb. In Linux the qdisc runs **before**
`validate_xmit_skb()` segments a GSO skb (`__dev_queue_xmit` → `__dev_xmit_skb` → qdisc; the
`validate_xmit_skb_list()` split happens on the way to the driver), so netem enqueued — and
dropped — the whole 2-MSS unit as ONE packet.

Why every existing check passed:

* the pcap still showed correct 1514-byte frames, because segmentation happens *after* the qdisc,
  so `max_packet_size <= 1514` (`MAX_ETHERNET_FRAME`) was always true;
* `REQUIRED_OFF_FEATURES` / `verify_offloads()` verified `tcp-segmentation-offload`,
  `generic-segmentation-offload`, `generic-receive-offload` and `tx-checksumming` as `off` on both
  ends — and they genuinely were off. **The ethtool features are not sufficient**: they bound the
  frames on the wire, not the skb the TCP stack hands to the qdisc. `netns-netem.md` §2.1's
  reasoning ("with TSO cleared `sk_can_gso()` is false, so the stack emits MSS-sized skbs") is
  falsified at runtime on this kernel; §2.3 is corrected accordingly.

Impact on the science: byte-level loss ran ~1.67x the configured rate; losses arrived correlated in
pairs rather than iid; and — worst — the loss-exposure granularity was 2 segments, which roughly
halves the harness's sensitivity to the packet-count differences the whole project exists to
measure (the PQ key exchange adds ~2 wire packets to ~15).

### The fix (pqbench/netns.py)

`NamespaceManager._setup()` gained step 4b, `_limit_segmentation()`, applied in **both** namespaces
and on **both** veth ends, always (independent of `disable_offloads`):

```
ip netns exec ns_client sysctl -q -w net.ipv4.tcp_min_tso_segs=1     # REQUIRED_TCP_SYSCTLS
ip netns exec ns_server sysctl -q -w net.ipv4.tcp_min_tso_segs=1
ip -n ns_client link set dev veth-c gso_max_segs 1                   # REQUIRED_GSO_MAX_SEGS
ip -n ns_server link set dev veth-s gso_max_segs 1
ip netns exec ns_client sysctl -n net.ipv4.tcp_min_tso_segs          # read back, must be "1"
ip -n ns_client -d -j link show dev veth-c                           # read back, "gso_max_segs":1
... same for the server end
```

`verify_segmentation()` raises `NetnsError` naming the offending namespace/device if either knob
did not take, and setup's existing teardown-on-failure path removes the half-built namespaces.
`TCP_SYSCTL_KEYS` (recorded) is unchanged; `REQUIRED_TCP_SYSCTLS` (set) is the new list, and
`tcp_min_tso_segs` is now in both.

Why both knobs, when either looks sufficient on paper:

* **the sysctl alone is not enough** — `min_tso_segs` is only the *floor*. `pacing_bytes / mss_now`
  can exceed one segment on an unthrottled veth (in slow start `tcp_pacing_ss_ratio` is 200 %), so
  multi-segment skbs remain possible.
* **`gso_max_segs 1` alone would in theory be enough** — it is the final clamp in `tcp_tso_segs()`
  and `sk_setup_caps` takes `max(dev->gso_max_segs, 1)` — but that is exactly the kind of
  source-level derivation that already failed once here (the ethtool argument above), and the
  repo's own research note flagged it as runtime-UNVERIFIED. The sysctl is the knob the *evidence*
  points at, the link attribute is the belt, and the new runtime gate is what actually settles it.
* **`gso_max_size` is recorded, not changed.** It is a byte cap, read for IPv4 through
  `dev->gso_ipv4_max_size` (kernel >= 6.3) and reduced by `1 + MAX_TCP_HEADER`; bounding it to the
  MTU puts `sk_gso_max_size - 1 - MAX_TCP_HEADER` *below* one MSS, i.e. into the regime where only
  `max(size_goal, mss_now)` in `tcp_xmit_size_goal()` keeps the sender emitting full segments at
  all. A sub-MSS sender would corrupt the packet-count measurement in a different way, so only the
  segment-count knob is set. `gso_max_size`, `gso_ipv4_max_size`, `tso_max_segs`, `tso_max_size`
  and `gro_max_size` are read back and stored as evidence (`GSO_LINK_FIELDS`).

### Client -> server direction, and tcp_autocorking

Both were investigated; **no further change was justified** (the fix above is symmetric and already
covers both ends).

* **c2s cannot form a multi-segment skb in this workload.** Largest ClientHello record in the
  dataset is 1404 B (X25519MLKEM768; 1372 B for MLKEM768, 220 B for X25519) against
  `client_tcpi_snd_mss = 1448`, and `data_packet_count_c2s` is 2-4. Measured: in 400 trials with
  exactly one `netem_drops_c2s`, the 60 measurable c2s first-pass holes are **6 B (x15), 58 B
  (x21) and 64 B (x24)** — one CCS record, one encrypted Finished, or the two coalesced — never a
  multiple of anything, never near 2 MSS. (The other 340 have no measurable hole: the drop hit the
  ClientHello, which is the first data segment and so leaves no hole above the anchor, or a pure
  ACK.) The direction is nevertheless protected structurally, because the sysctl is set in both
  namespaces and `gso_max_segs` on both devices — a future flight above one MSS (client certs,
  deeper chains, a larger group) would otherwise reintroduce the bug exactly where it hurts most.
* **`tcp_autocorking = 1` is left alone** (it stays in `TCP_SYSCTL_KEYS`, recorded per run). The
  64-byte holes above *are* corking (or a single rustls write) merging CCS + Finished, but corking
  appends to the tail skb only while `skb->len < size_goal`, and with `gso_max_segs 1` /
  `tcp_min_tso_segs 1` `tcp_xmit_size_goal()` returns `size_goal == mss_now`, so it can never
  produce a multi-segment skb. Turning it off would change the packetisation of the client's small
  flights (two segments instead of one) — a deviation from stock Linux that affects both arms
  identically and buys nothing for drop granularity.

### Recorded in the data, no schema change (`SCHEMA_VERSION` stays 2)

* `NetemController.describe()` — stored verbatim as `profile_verifications.netem_json` — gained a
  `segmentation` block: `guard` (`one_segment_per_skb/v1`), `applied`, `verified`, `sysctl_set`,
  `sysctl_readback` per namespace, `gso_max_segs_requested`, `gso_max_size_changed: false`,
  `link_readback` per device and the exact `argv`.
* `runs.notes` gained `segmentation_guard=one_segment_per_skb/v1` (next to
  `tcp_metrics_policy=flush_per_trial`), so `SELECT … WHERE notes LIKE '%segmentation_guard=%'`
  separates post-fix datasets from pre-fix ones without touching the schema.

### The validity gate (`pqbench check-env --full`, root only)

`EnvChecker._selftest_drop_granularity()` runs inside the existing throwaway namespace pair, after
the frame-size check:

1. install netem with `loss 5 %` per direction, no delay;
2. `tcpdump` on `veth-c` (post-qdisc for c2s, post-drop for s2c → both directions' holes are in the
   one capture);
3. push `SELFTEST_GAP_BYTES` (1 MiB) server → client, then 1 MiB client → server over the same
   connection (sequential phases, so neither side can deadlock in `sendall`);
4. read netem's own counters (drops must be > 0, else the gate says so);
5. decode the pcap through `PcapFrameReader` → `FrameDecoder` → `TcpFlowAnalyzer` (no TLS scanning:
   this is raw bulk data) and classify the first-pass holes per direction with the pure
   `cli.first_pass_gaps`.

It asserts, **per direction**: at least `SELFTEST_MIN_GAPS` (3) first-pass holes were observed, at
least one hole is exactly 1 MSS, and one-MSS holes outnumber all multi-MSS and ragged holes
combined. With the bug present every hole is 2 MSS, `single == 0`, and the step FAILS with "NO
one-segment gap … netem is dropping multi-segment super-packets". Applying the same criterion to
the archived evidence (19 single vs 20 paired) also fails, i.e. the gate reproduces the bug it was
written for.

**This gate has NOT been executed.** It needs root (namespaces, tc, tcpdump) and none was available
when it was written; a sweep was also running, so no namespace/tc/tcpdump command was issued at all.
Only its pure parts are unit-tested (against synthetic pcaps). Run it yourself:

```
sudo .venv/bin/python -m pqbench check-env --full
```

and expect, among the `netns self-test` steps:

```
ok   segmentation guard: one_segment_per_skb/v1: net.ipv4.tcp_min_tso_segs=1, gso_max_segs=1 …
ok   lossy bulk transfer (5% per direction): … netem drops c2s=… s2c=…
ok   drop granularity s2c: MSS 1448 B, N first-pass gaps, 1xMSS=… 2xMSS=… — one-segment gaps dominate …
ok   drop granularity c2s: …
```

### Tests

`tests/test_netns.py`: the sysctl appears once per namespace with value 1 and the key is in both
the SET and the RECORD list; `gso_max_segs 1` on both veths and no `gso_max_size` write; the
read-back uses `sysctl -n` and `ip -d -j link show`; a value that did not take (`2`), a
`gso_max_segs` that did not take (`65535`) and an `ip` too old to report the field each raise
`NetnsError` and tear the namespaces down; the metadata dict content; `describe()` carrying it.
`tests/test_cli.py`: the pure classifier on synthetic pcaps built by the new
`tests/pcap_synth.BulkTransferFixture` — single drops → 1-MSS holes and `ok`; adjacent drop pairs
(one super-packet) → 2-MSS holes, not `ok`, and the frames are still ≤ 1514 B; the c2s direction;
retransmissions and hole repairs ignored; too few holes → inconclusive; a rare legal adjacent pair
still `ok`; ragged/overlap/empty/`mss<=0` handling; and that the gate is wired into
`check_netns_selftest`. Suite green at 825 (807 + 18).

## macOS: the core did not compile at all, and now does (`tcpinfo.rs`, `rto.rs`)

`pqbench-core/src/tcpinfo.rs` was headed *"Linux-only socket introspection"* and carried **no
`#[cfg(target_os = …)]` guard**, so `cargo build` failed outright on `aarch64-apple-darwin` and
`x86_64-apple-darwin`: in the pinned `libc 0.2.189`, `SOL_TCP` exists only under `linux_like`, and
`TCP_INFO` and `struct tcp_info` do not exist on Apple targets at all. Nothing could be developed
on a Mac — not `list-groups`, not `gen-certs`, not a loopback handshake. This is the fix, and the
rule it follows is DESIGN.md §13.32: **build and run anywhere, measure only on Linux, and report
what the kernel does not tell you as absent rather than inventing it.**

### What Darwin actually offers, and what was mapped

`getsockopt(IPPROTO_TCP, TCP_CONNECTION_INFO = 0x106)` → `struct tcp_connection_info`
(`libc-0.2.189/src/unix/bsd/apple/mod.rs:1143`, constant at `:2933`). It is not a renamed
`tcp_info`, so each field was decided separately and **exactly one was mapped**:

| `TcpInfoSummary` | Darwin | decision |
|---|---|---|
| `snd_mss` | `tcpi_maxseg` | **MAPPED** — both are the send MSS in bytes |
| `total_retrans`, `retrans`, `lost` | — | `null`. No retransmitted-*segment* counter exists. `tcpi_txretransmitbytes` is BYTES; `tcpi_rxretransmitpackets` is what the peer retransmitted to *us*. Bytes ÷ MSS would fabricate the project's most load-bearing number (§13.4) |
| `snd_cwnd` | `tcpi_snd_cwnd` | `null`. Same name, different quantity: Linux counts segments, Darwin bytes |
| `rtt_us`, `rttvar_us`, `rto_us` | `tcpi_srtt`, `tcpi_rttvar`, `tcpi_rto` | `null`. xnu's `netinet/tcp.h` documents these as **milliseconds**; that header cannot be read from the Linux build host, and a probably-right unit is a silent 1000× error in a latency field |
| `dsack_dups`, `total_rto`, `total_rto_time_ms`, `total_rto_recoveries` | — | `null`. Linux `tcp_info` extensions (4.18, 6.9), no counterpart |

So on a Mac the JSON `tcp_info` block is **present and honest**: `snd_mss` is a number, everything
else is `null`, and a row from a Mac is recognisable by `total_retrans: null`.

### Keeping Linux byte-identical

Making the eight previously-mandatory fields `Option<u32>` is what lets absence be expressed at
all. On Linux every one of them is `Some`, and `serde` writes `Some(0)` as `0`, so the emitted line
does not change — no key added, renamed, removed or reordered, and `SCHEMA_VERSION` stays 2. That
was checked by running a real handshake, not by reading the code:

```text
tcp_info = {"total_retrans": 0, "lost": 0, "retrans": 0, "snd_mss": 38400, "snd_cwnd": 10,
            "rtt_us": 76, "rttvar_us": 44, "rto_us": 204000, "dsack_dups": 0, "total_rto": 0,
            "total_rto_time_ms": 0, "total_rto_recoveries": 0}      # nulls: []
```

A platform marker field inside `tcp_info` was deliberately **not** added: it would have changed the
Linux JSON for no measurement benefit (the sweep layer needs netns + netem, so no macOS row can
ever reach a database anyway). The Python side needed no change at all — `runner._opt_int` already
drops nulls and every `trials.client_tcpi_*` column is nullable.

### The worked example's arm refuses to run off Linux

`TCP_RTO_MIN_US` is option **45** in Linux's `IPPROTO_TCP` namespace (Linux 6.11+) and nothing in
Darwin's, so `rto.rs` gained:

```rust
pub const RTO_MIN_US_SUPPORTED: bool = cfg!(target_os = "linux");
```

`read_rto_min_us` → `None`, `set_rto_min_us` → `ErrorKind::Unsupported` with a message naming the
platform. That flows through the existing `RecoveryInfo::error` → `failed()` → exit-2 configuration
failure, so `--recovery-arm rto_low` on a Mac **fails loudly** instead of quietly running at the
kernel default: an `rto_low` row that actually ran at 200 ms would poison the comparison the worked
example exists to demonstrate. The `base` control arm is untouched and records `default_us: null`.

### Two more blockers, found only by actually cross-checking

The earlier survey concluded "nothing else in the crate is Linux-specific". Type-checking against
the real Darwin `libc` disproved that twice, both in `rto.rs::connect_with_floor`:

```text
error[E0063]: missing field `sin_len` in initializer of `sockaddr_in`   rto.rs:359
error[E0063]: missing field `sin6_len` in initializer of `sockaddr_in6` rto.rs:377
```

1. `SOCK_CLOEXEC` / `SOCK_NONBLOCK` as `socket(2)` *type* flags are a Linux/\*BSD extension; Apple
   defines neither (`libc` has them for freebsdlike, netbsd and openbsd only). Darwin therefore
   gets `fcntl(F_SETFD, FD_CLOEXEC)` + `fcntl(F_SETFL, O_NONBLOCK)` immediately after `socket(2)`;
   non-atomic, but the fd has not been handed to anything yet. Linux keeps the atomic single call.
2. BSD's `sockaddr_in` / `sockaddr_in6` begin with a length byte. Added as `#[cfg]`-gated fields
   *inside* the existing struct literals, so the Linux initialiser is byte-for-byte what it was;
   `connect(2)` is given the length explicitly either way, so this only satisfies the struct's own
   definition.

### How this was verified without a Mac

`cargo check --target …-apple-darwin` on the crate itself is impossible here: `aws-lc-sys 0.45.0`
compiles its own assembly, and the host `cc` rejects `-arch arm64 -mmacosx-version-min=11.0`
(no Apple SDK). So the two files that touch `libc` were type-checked **as they are**, by absolute
path, in a scratch crate carrying only their dependencies (`libc`, `serde`, `serde_json`, `clap`,
pinned to the same versions):

```rust
#[path = "/…/pqbench-core/src/tcpinfo.rs"] pub mod tcpinfo;
#[path = "/…/pqbench-core/src/rto.rs"]     pub mod rto;
```

```bash
rustup target add aarch64-apple-darwin x86_64-apple-darwin
cargo check  --target aarch64-apple-darwin --all-targets        # clean
cargo check  --target x86_64-apple-darwin  --all-targets        # clean
cargo clippy --target aarch64-apple-darwin --all-targets -- -D warnings   # clean
cargo clippy --target x86_64-apple-darwin  --all-targets -- -D warnings   # clean
# and the third `platform` arm (neither Linux nor Apple), so it cannot rot unnoticed:
rustup target add x86_64-unknown-freebsd && cargo check --target x86_64-unknown-freebsd --all-targets
```

`--all-targets` compiles the `#[cfg(test)]` modules too, so the non-Linux *test* code is
type-checked as well. Every Darwin symbol used was additionally confirmed to exist in the vendored
`libc 0.2.189` source: `TCP_CONNECTION_INFO` (`apple/mod.rs:2933`), `tcp_connection_info`
(`:1143`), `F_GETFD`/`F_SETFD` (`:2424`, `:2425`), `FD_CLOEXEC` (`unix/mod.rs:259`), `IPPROTO_TCP`
(`unix/mod.rs:338`), `POLLIN`/`POLLERR`/`POLLNVAL`/`POLLOUT` and `O_NONBLOCK` (`unix/bsd/mod.rs`).

**Still unverified, and stated as such in DESIGN.md §13.32:** the whole-crate link on real
hardware, and whether `TCP_CONNECTION_INFO` succeeds on a loopback socket at run time. If it does
not, `read_tcp_info` returns `None`, the block is `null`, and the tests accept that.

### Tests

`src/tcpinfo.rs`: `tcp_info_on_connected_socket` is now `#[cfg(target_os = "linux")]` and asserts
every field is `Some` (a `None` there would mean the recovery-arm safety instrumentation had gone
missing silently); the new `#[cfg(not(target_os = "linux"))] tcp_info_off_linux_is_absent_not_invented`
asserts the honesty contract — on Apple the block is present and `snd_mss` mapped, and on every
non-Linux platform each of the eleven unmappable fields is `None`. `tcp_info_bad_fd_is_none` and
`wait_readable_times_out_and_wakes` are POSIX and stay shared.

`src/rto.rs`: the five tests that assert *Linux kernel* behaviour (the 200 ms default, the
two-jiffy `EINVAL` granularity, the `rttvar`-seeding experiment, `confirm`'s readback) are
`#[cfg(target_os = "linux")]`. `base_arm_changes_nothing`, `connect_with_floor_reports_connect_failures`,
`bad_fd_never_panics` and `arm_names_are_the_cli_spelling` pass on both platforms unchanged — the
first three because "the option is unavailable" produces the same observable outcomes they already
assert.

`tests/loopback.rs`: `assert_success_pair` asserts the `tcp_info` key is **present** on every
platform, plus (Linux) a full object with `snd_mss > 0`, and (non-Linux) that `total_retrans` is
null — the absence is tested rather than assumed. The `recovery.applied_us == 200_000` assertion is
Linux-gated the same way. `both_recovery_arms_handshake_over_loopback` is Linux-only (there is no
`rto_low` arm elsewhere); `an_impossible_rto_floor_fails_the_trial` deliberately is **not** gated,
because off Linux *every* floor is impossible and the trial must fail identically. The two RTO
constants get `#[cfg_attr(not(target_os = "linux"), allow(dead_code))]`.

Linux, unchanged: **46 unit + 12 loopback = 58 passing**, `clippy --all-targets -- -D warnings` and
`cargo fmt --check` clean, and the Python suite still **878 passed**. On macOS the cfg gates leave
**41 unit + 11 loopback = 52** tests compiled (6 Linux-only tests out, 1 non-Linux test in); that
arithmetic follows from the gates, but it has not been run on a Mac.
