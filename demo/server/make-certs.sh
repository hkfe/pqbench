#!/usr/bin/env bash
# Generate the demo CA and the server certificate (ECDSA P-256) into DIR (default ./certs).
# The private keys stay on the machine that runs this; they are never committed (see .gitignore).
#   make-certs.sh [DIR] [extra SAN, e.g. IP:20.1.2.3]
set -euo pipefail
DIR=${1:-certs}
EXTRA_SAN=${2:-}
mkdir -p "$DIR"
cd "$DIR"
if [[ -s server.pem && -s server.key && -s ca.pem ]]; then
  echo "certs already exist in $(pwd)"; exit 0
fi
umask 077
openssl ecparam -name prime256v1 -genkey -noout -out ca.key
openssl req -x509 -new -key ca.key -sha256 -days 90 -subj "/CN=pqbench demo CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" -out ca.pem
openssl ecparam -name prime256v1 -genkey -noout -out server.key
SAN="DNS:pqdemo.local"
[[ -n "$EXTRA_SAN" ]] && SAN="$SAN,$EXTRA_SAN"
cat > ext.cnf <<CNF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=$SAN
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
CNF
openssl req -new -key server.key -subj "/CN=pqdemo.local" -out server.csr
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 90 -sha256 \
  -extfile ext.cnf -out server.pem
rm -f server.csr ext.cnf ca.srl
chmod 644 ca.pem server.pem
echo "wrote $(pwd)/{ca.pem,server.pem,server.key} (SAN $SAN)"
