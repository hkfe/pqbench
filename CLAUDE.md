# pqbench — agent onboarding

Read `docs/HANDOFF.md` before doing anything else. It is the orientation
document and carries the reading order, the repository map, the current state,
and the ordered next actions. Everything below is the minimum you need to avoid
doing damage before you get there.

## What this is

A measurement harness for the network delivery cost of post-quantum key
exchange and signatures in TLS 1.3. A Rust core (`pqbench-core`) performs one
instrumented handshake per process; a Python package (`pqbench`) sweeps it
across an emulated network grid, captures packets, and stores every trial in
SQLite.

It exists to support a **Stripe Young Scientist** entry. The competition
requires a novel or substantial optimisation. **The author designs that
optimisation.** A retransmission-timeout intervention already exists in the
tree: it is a *worked example* proving the harness can referee an intervention
with a control. Never present it as the project's contribution.

## Rules that matter

- **The measurement is the product.** Never run builds, test suites, or
  anything CPU-heavy while a sweep is running. Doing so contaminated a run
  once. Check with `ps -eo args | grep '[p]qbench sweep'` first.
- **Open result databases read-only**: `sqlite3.connect('file:...?mode=ro',
  uri=True)`. Never write to one.
- **`results.db` holds two runs.** Every query must filter by `run_id`, or it
  silently pools two different measurement regimes.
- **Run 1 is pre-fix data.** Its certificate result stands; its key-exchange
  result is **NOT RESOLVED**, never "no effect". Say so wherever you cite it.
- **Medians and percentiles, never bare means** of a latency distribution.
- **No raw SQL outside `pqbench/storage/repository.py`.**
- Where code and `docs/DESIGN.md` disagree, the design wins. Its §13 records 32
  resolved decisions; read the relevant one before changing behaviour.
- The sweep needs root for namespaces, `tc` and `tcpdump`. The CLI re-execs
  itself under `sudo` and prompts once. It cannot run at all on macOS.

## Environment

- Python: use the venv at `.venv/` only. Tests:
  `.venv/bin/pytest -o addopts="" -q -p no:cacheprovider tests/` (878 passing).
- Rust: `export PATH="$HOME/.cargo/bin:$PATH"` first, then
  `cargo build --release && cargo test --release` (58 passing), plus
  `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check`.
- On macOS the core builds and its loopback tests run, but the sweep does not.
  See `docs/MOVING-TO-MAC.md`.

## Where things are

| Document | What it is |
|---|---|
| `docs/HANDOFF.md` | **Start here.** State, reading order, next actions |
| `docs/STRIPE-YOUNG-SCIENTIST.md` | The competition argument, evidence, prior art, limitations |
| `docs/ADDING-AN-OPTIMISATION.md` | How to design and evaluate your own intervention |
| `docs/RESULTS-CLIFF.md` | The baseline's strongest result |
| `docs/RESULTS-RUN-1.md` | The first full grid (pre-fix; read the caveat) |
| `docs/RESULTS-ARMS.md` | The worked example, not the contribution |
| `docs/MLKEM768-BOTTLENECKS.md` | 30 claimed bottlenecks, surveyed and scored |
| `docs/SPEC.md`, `docs/DESIGN.md` | The build spec and the contracts |
| `docs/MOVING-TO-MAC.md`, `docs/SETUP-WSL.md` | Platform setup |

Datasets ship compressed under `data/`. Gunzip before use.

## Codenames

Display labels only. Canonical names stay `classical` / `hybrid` / `pq_only` in
config, CLI and database. Source of truth: `pqbench/codenames.py`.

Sparrow = X25519 · Osprey = X25519MLKEM768 · Falcon = MLKEM768 ·
Condor = MLKEM1024 · Kestrel = MLKEM512 · Harrier = SecP256r1MLKEM768 (the last three optional;
Condor was excluded from the reference-box experiments, all six run in `configs/sweeps/sweep-suite.yaml`).
