#!/usr/bin/env bash
# Interop matrix setup (docs/INTEROP.md). Ubuntu/Debian, run from the repository root:
#
#   scripts/interop/setup.sh            # install packages, build, generate certs, print versions
#   INTEROP_WORK=~/interop-work scripts/interop/setup.sh
#
# What it does:
#   1. refuses to run while a pqbench sweep is running (this is CPU work);
#   2. apt-installs gnutls-bin, golang-go, nginx (+ libnginx-mod-stream) and tcpdump. nginx.service is MASKED first so
#      the package never starts a system daemon on the measurement box; the matrix runs its own
#      nginx as the user, on a loopback port, from a config in the work directory;
#   3. builds pqbench-core (release) and the Go crypto/tls server;
#   4. generates one ECDSA P-256 chain with pqbench-core gen-certs (used by every server);
#   5. writes the exact versions to $INTEROP_WORK/versions.txt.
# Nothing is written inside the repository except pqbench-core/target.
set -euo pipefail

WORK="${INTEROP_WORK:-$HOME/interop-work}"
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
export PATH="$HOME/.cargo/bin:$PATH"

if ps -eo args | grep -q '[p]qbench sweep'; then
    echo "a pqbench sweep is running; refusing to build or install now" >&2
    exit 3
fi

mkdir -p "$WORK/bin"

if [ "${SKIP_APT:-0}" != 1 ]; then
    sudo systemctl mask nginx.service >/dev/null 2>&1 || true
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q \
        gnutls-bin golang-go nginx libnginx-mod-stream tcpdump openssl >/dev/null
fi

(cd "$REPO/pqbench-core" && nice cargo build --release -q)
CORE="$REPO/pqbench-core/target/release/pqbench-core"

if command -v go >/dev/null; then
    (cd "$REPO/scripts/interop/goserver" && GOTOOLCHAIN=local GOFLAGS=-trimpath \
        nice go build -o "$WORK/bin/goserver" .)
fi

if [ ! -f "$WORK/certs/ecdsa_p256/depth1/chain.pem" ]; then
    "$CORE" gen-certs --out "$WORK/certs" --profiles ecdsa_p256 --depths 1 >/dev/null
fi

{
    echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "repo: $(git -C "$REPO" rev-parse HEAD)"
    echo "os: $(. /etc/os-release && echo "$PRETTY_NAME") kernel $(uname -r) $(uname -m)"
    echo "openssl: $(openssl version)"
    echo "python3: $(python3 --version 2>&1)"
    command -v go >/dev/null && echo "go: $(go version)"
    command -v gnutls-serv >/dev/null && echo "gnutls-serv: $(gnutls-serv --version | head -1) (libgnutls $(dpkg-query -W -f='${Version}' 'libgnutls30*' 2>/dev/null | head -1))"
    command -v nginx >/dev/null && echo "nginx: $(nginx -v 2>&1) ($(nginx -V 2>&1 | grep -o 'built with OpenSSL [^ ]*' || true); runtime $(dpkg-query -W -f='${Version}' libssl3t64 2>/dev/null || true); libnginx-mod-stream $(dpkg-query -W -f='${Version}' libnginx-mod-stream 2>/dev/null || echo absent))"
    command -v tcpdump >/dev/null && echo "tcpdump: $(tcpdump --version 2>&1 | head -1)"
    echo "pqbench-core: $("$CORE" --version) / $("$CORE" list-groups | python3 -c 'import json,sys; j=json.load(sys.stdin); print("rustls", j["rustls_version"], j["provider_name"], j["provider_version"])')"
} | tee "$WORK/versions.txt"
