#!/usr/bin/env bash
# One-time setup of the demo server on a plain Ubuntu VM (e.g. a small Azure VM), then start it at
# every boot with systemd. Run ON the server, from the repo checkout:
#
#   git clone https://github.com/hkfe/pqbench.git && cd pqbench
#   sudo demo/server/deploy-ubuntu.sh [--iface eth0] [--public-ip 20.1.2.3]
#
# Ubuntu 26.04: the system Python already links OpenSSL >= 3.5, so only apt packages are installed.
# Ubuntu 24.04: its OpenSSL (3.0) has no ML-KEM, so Nix is installed and server.sh takes Python,
#               OpenSSL, clang and bpftool from demo/server/shell.nix (nixos-25.11).
# Either way the kernel must be >= 6.6 (Ubuntu 24.04 on Azure ships 6.8; 26.04 ships 7.0).
#
# Afterwards: open TCP 18444-18446 inbound in the VM's network security group (see demo/README.md).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
[[ $EUID -eq 0 ]] || { echo "run with sudo"; exit 2; }
IFACE=""; PUBIP=""
while [[ $# -gt 0 ]]; do
  case $1 in
    --iface) IFACE=$2; shift 2;;
    --public-ip) PUBIP=$2; shift 2;;
    *) echo "unknown option $1"; exit 2;;
  esac
done
. /etc/os-release
echo "== $PRETTY_NAME, kernel $(uname -r)"
kv=$(uname -r | awk -F. '{print $1*100+$2}')
(( kv >= 606 )) || { echo "kernel $(uname -r) is older than 6.6: ack_hold2 needs >= 6.6"; exit 1; }
[[ -n $IFACE ]] || IFACE=$(ip route show default | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
[[ -n $PUBIP ]] || PUBIP=$(curl -s -4 --max-time 5 https://ifconfig.me || true)
echo "== clients arrive on $IFACE; public IP ${PUBIP:-unknown}"

export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q iproute2 ethtool curl openssl xz-utils ca-certificates

if python3 -c 'import ssl,sys; sys.exit(ssl.OPENSSL_VERSION_INFO < (3,5))' 2>/dev/null; then
  echo "== system OpenSSL has ML-KEM: installing the BPF toolchain from apt"
  apt-get install -y -q python3 clang llvm libbpf-dev linux-libc-dev bpftool || \
    apt-get install -y -q python3 clang llvm libbpf-dev linux-libc-dev "linux-tools-$(uname -r)" linux-tools-common
  NIXPATH=""
else
  echo "== system OpenSSL is $(openssl version): installing Nix for OpenSSL >= 3.5"
  if [[ ! -x /nix/var/nix/profiles/default/bin/nix-shell ]]; then
    curl -sSfL https://nixos.org/nix/install -o /tmp/nix-install.sh
    sh /tmp/nix-install.sh --daemon --yes
  fi
  # shellcheck disable=SC1091
  . /nix/var/nix/profiles/default/etc/profile.d/nix-daemon.sh
  NIXPATH=/nix/var/nix/profiles/default/bin:
  echo "== fetching the server tools (first time only, a few minutes)"
  nix-shell -I nixpkgs=channel:nixos-25.11 "$HERE/shell.nix" --run 'python3 -c "import ssl; print(ssl.OPENSSL_VERSION)"'
fi

SAN=""
[[ -n $PUBIP ]] && SAN="IP:$PUBIP"
cat >/etc/systemd/system/pqdemo.service <<UNIT
[Unit]
Description=pqbench exhibition demo chat server (ports 18444-18446, ack_hold2 on 18446)
After=network-online.target
Wants=network-online.target

[Service]
Type=forking
Environment=PATH=${NIXPATH}/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
Environment=NIX_REMOTE=daemon
ExecStart=$HERE/server.sh start --iface $IFACE ${SAN:+--san $SAN}
ExecStop=$HERE/server.sh stop
PIDFile=$HERE/state/server.pid
TimeoutStartSec=900
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable pqdemo.service
systemctl restart pqdemo.service
sleep 2
systemctl --no-pager status pqdemo.service | head -n 12 || true
"$HERE/server.sh" status
cat <<EOF

== Done. The demo server starts at every boot (systemd unit pqdemo.service).
   Stop:    sudo systemctl stop pqdemo      Start: sudo systemctl start pqdemo
   Log:     sudo journalctl -u pqdemo; $HERE/state/server.log
   Still needed: allow inbound TCP 18444-18446 in the VM's network security group.
   On each Mac: demo/mac/start-demo.sh ${PUBIP:-<server-ip>}
EOF
