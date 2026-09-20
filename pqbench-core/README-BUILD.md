# Building `pqbench-core`

`pqbench-core` is the Rust handshake core of pqbench: one TLS 1.3 handshake per
invocation (rustls 0.23 + aws-lc-rs), instrumented, JSON `TrialResult` on stdout.
Everything below runs **inside WSL2** (Ubuntu). Never build on the Windows side and
never keep the repository under `/mnt/c/`.

## System packages (apt)

The `aws-lc-sys` crate compiles the AWS-LC C library during the first build, so a C
toolchain is required:

```bash
sudo apt update
sudo apt install -y build-essential cmake pkg-config curl git
```

| package | why |
|---|---|
| `build-essential` | `gcc`/`cc`, `make`, libc headers — compiles AWS-LC |
| `cmake` | preferred build driver of `aws-lc-sys` (falls back to `cc` without it, slower) |
| `pkg-config` | dependency probing by build scripts |
| `curl` | fetching `rustup` |
| `git` | harness records the commit hash |

Not needed: `clang`/`libclang` (aws-lc-sys ships pre-generated bindings for
`x86_64-unknown-linux-gnu`), `perl`/`golang` (only for FIPS builds, which we do not use).

The rest of the harness (Python side) additionally needs `iproute2`, `tcpdump`,
`ethtool`, `iputils-ping` and a kernel with `sch_netem` — see the repository README.

## Rust toolchain

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
export PATH="$HOME/.cargo/bin:$PATH"        # add to ~/.bashrc
rustc --version                            # 1.98.1 or newer (edition 2024)
```

## Build

```bash
cd ~/pqbench/pqbench-core
export PATH="$HOME/.cargo/bin:$PATH"
cargo build --release
```

The first build compiles AWS-LC and takes a few minutes (about 40 s on a 32-core
i9-13900F, considerably longer on a laptop); later builds are incremental. The binary is
`target/release/pqbench-core`, which is the path the Python orchestrator uses
(`<repo>/pqbench-core/target/release/pqbench-core`). Build as your normal user, never
with `sudo`.

`build.rs` scans `Cargo.lock` and bakes the resolved `rustls`, `aws-lc-rs` and `rcgen`
versions into the binary; they appear in every JSON document the tool prints.

## Check the result

```bash
./target/release/pqbench-core list-groups          # every kx group the provider offers
./target/release/pqbench-core gen-certs --out ../fixtures/certs
```

`list-groups` must show `classical`, `hybrid` and `pq_only` as `available: true` and
both certificate profiles (`ecdsa_p256`, `mldsa44`) as available. `gen-certs` writes
`DIR/<profile>/depth<N>/{ca.pem,chain.pem,leaf.pem,leaf.key}` plus `DIR/manifest.json`;
an unavailable profile is recorded as `available:false` with the reason (exit code still 0).

Manual loopback smoke test (functional only; never benchmark over loopback):

```bash
B=./target/release/pqbench-core
$B server --bind 127.0.0.1:0 --kex hybrid --cert-dir ../fixtures/certs/mldsa44/depth1 2>ready.txt &
sleep 0.2; PORT=$(sed -n 's/^READY 127.0.0.1:\([0-9]*\)$/\1/p' ready.txt)
$B client --connect 127.0.0.1:$PORT --kex hybrid --ca ../fixtures/certs/mldsa44/depth1/ca.pem --sni pqbench.local
wait
```

## Tests, lints, formatting

```bash
cargo test --release                          # unit tests + tests/loopback.rs (spawns the binary over 127.0.0.1)
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

No test needs root or network namespaces.

## CLI summary

```
pqbench-core list-groups
pqbench-core gen-certs --out DIR [--profiles ecdsa_p256,mldsa44] [--depths 1,2,3] [--force]
pqbench-core server --bind IP:PORT --kex {classical|hybrid|pq_only} --cert-dir DIR/<profile>/depth<N> [--timeout-ms 30000] [--sni pqbench.local]
pqbench-core client --connect IP:PORT --kex {classical|hybrid|pq_only} --ca DIR/<profile>/depth<N>/ca.pem --sni pqbench.local [--timeout-ms 15000]
```

Exit codes: 0 success, 1 trial failure (`io`, `tls`, `hello_retry_request`, `kex_mismatch`,
`protocol`), 2 configuration error (`config`; the server prints no `READY` line), 3 `timeout`.
Stdout always carries exactly one JSON line once arguments parse; the server prints
`READY <ip>:<port>` on stderr once it is listening.
