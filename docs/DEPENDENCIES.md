# Dependencies

Everything is installed inside WSL2. Versions are the ones verified on the reference machine
(Ubuntu 26.04, kernel 6.18.33.2-microsoft-standard-WSL2) on 2026-09-19.

## System packages (apt)

| Package | Why | Version seen |
|---|---|---|
| `build-essential` (gcc/cc, make) | compiles `aws-lc-sys` (C) for the Rust core | gcc 15.2.0, make 4.4.1 |
| `cmake` | `aws-lc-sys` build | 4.2.3 |
| `pkg-config` | `aws-lc-sys` build | 2.5.1 |
| `iproute2` (`ip`, `tc`) | namespaces, veth, netem; must support `-j` JSON and `-n NS` | 6.19 |
| `tcpdump` | per-trial pcap on `veth-c` (`-Z root`, `--time-stamp-precision=nano`) | 4.99.6 |
| `ethtool` | `-K tso off gso off gro off tx off` on both veth ends (mandatory for real packet boundaries) | 6.19 |
| `iputils-ping` | RTT verification before each profile block (median of per-reply times) | 20250605 |
| `sudo` (sudo-rs on 26.04) | `sweep`/`smoke` re-exec themselves as root | 0.2.13 |

Kernel requirements (checked by `pqbench check-env` from `/proc/config.gz`): `CONFIG_NET_NS=y`,
`CONFIG_VETH=y`, `CONFIG_NET_SCH_NETEM`, `CONFIG_NET_SCH_TBF`, `CONFIG_NET_SCH_PRIO` (`=y` or `=m`;
the Microsoft kernel ships them as modules under `/lib/modules/$(uname -r)/kernel/net/sched/`).

## Rust (`pqbench-core/Cargo.toml`, installed via rustup inside WSL2)

| Crate | Version | Role |
|---|---|---|
| rustls | 0.23.45 | TLS 1.3; `prefer-post-quantum` default feature |
| aws-lc-rs | 1.18.1 | crypto provider offering X25519, X25519MLKEM768, MLKEM768, ML-DSA-44 |
| rcgen | 0.14.10 (`aws_lc_rs`, `pem`; no default features) | test certificate chains (ECDSA P-256 and ML-DSA-44) |
| rustls-pki-types | 1.15.1 (`std`) | DER/PEM types |
| serde / serde_json | 1.0.229 / 1.0.151 | `TrialResult` JSON |
| clap | 4.6.7 (`derive`) | CLI |
| thiserror | 2.0.20 | `PqbenchError` |
| libc | 0.2.189 | `TCP_INFO` getsockopt, `poll()` for the accept timeout |

Toolchain: rustc/cargo 1.98.1 (edition 2024), rustfmt, clippy. The first build compiles
`aws-lc-sys` and takes several minutes.

## Python (`pyproject.toml`; venv at `.venv`, Python 3.14.4; `requires-python >= 3.11`)

| Distribution | Version | Role |
|---|---|---|
| scapy | 2.7.0 | synthetic pcaps for tests (`tests/pcap_synth.py`) |
| dpkt | 1.9.8 | pcap frame decoding in `pqbench.capture` |
| matplotlib | 3.11.2 | figures (Agg backend, `Figure` OO API only) |
| numpy | 2.5.3 | percentiles (`method="linear"`) |
| PyYAML | 6.0.3 | `sweep.yaml` loading (`yaml.safe_load`) |
| pytest | 9.1.1 | tests (optional extra `test`) |

No other Python dependency is used; anything beyond this table must be recorded here.

## Not dependencies (deliberately)

* No pandas, no seaborn, no pytest plugins.
* No Docker, no Windows-side tooling, no `/mnt/c` paths.
* No direct `rustls-webpki` dependency (transitive through rustls).
