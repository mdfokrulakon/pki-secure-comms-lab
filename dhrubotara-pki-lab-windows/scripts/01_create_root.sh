#!/usr/bin/env bash
# Step 1 - Create the OFFLINE root CA (ECDSA P-384, passphrase-protected key).
# In the real lab: run this on the separate root VM, then keep that VM switched off.
source "$(dirname "$0")/00_env.sh"

[ -f "$ROOT_DIR/certs/root.crt" ] && { echo "Root CA already exists at $ROOT_DIR"; exit 1; }
need_pass ROOT_PASS "Choose a passphrase for the ROOT key (write it down offline; do not reuse)"

mkdir -p "$ROOT_DIR"/{certs,private,newcerts,crl}
chmod 700 "$ROOT_DIR/private"
: > "$ROOT_DIR/index.txt"; echo 1000 > "$ROOT_DIR/serial"; echo 1000 > "$ROOT_DIR/crlnumber"

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 \
  -aes-256-cbc -pass env:ROOT_PASS -out "$ROOT_DIR/private/root.key"
chmod 400 "$ROOT_DIR/private/root.key"

openssl req -config "$LAB/config/root-ca.cnf" -new -x509 -sha384 -days 3650 \
  -key "$ROOT_DIR/private/root.key" -passin env:ROOT_PASS \
  -extensions v3_root_ca -out "$ROOT_DIR/certs/root.crt"

# Root CRL (empty now). The root signs it only when needed (valid 365 days).
openssl ca -config "$LAB/config/root-ca.cnf" -gencrl -passin env:ROOT_PASS \
  -out "$ROOT_DIR/crl/root.crl"

log_issuance "ROOT_CREATED" "fingerprint=$(openssl x509 -in "$ROOT_DIR/certs/root.crt" -noout -fingerprint -sha256 | cut -d= -f2)"
echo; echo "Root CA created:"; openssl x509 -in "$ROOT_DIR/certs/root.crt" -noout -subject -dates -fingerprint -sha256
