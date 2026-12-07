#!/usr/bin/env bash
# Step 2 - Create the online issuing CA, signed by the root (root key used once here).
source "$(dirname "$0")/00_env.sh"

[ -f "$ISSUING_DIR/certs/issuing.crt" ] && { echo "Issuing CA already exists"; exit 1; }
[ -f "$ROOT_DIR/certs/root.crt" ] || { echo "Run 01_create_root.sh first"; exit 1; }
need_pass ROOT_PASS "ROOT key passphrase (root is used ONLY for this signing)"
need_pass ISSUING_PASS "Choose a passphrase for the ISSUING key"

mkdir -p "$ISSUING_DIR"/{certs,private,newcerts,crl,csr}
chmod 700 "$ISSUING_DIR/private"
: > "$ISSUING_DIR/index.txt"; echo 2000 > "$ISSUING_DIR/serial"; echo 2000 > "$ISSUING_DIR/crlnumber"

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 \
  -aes-256-cbc -pass env:ISSUING_PASS -out "$ISSUING_DIR/private/issuing.key"
chmod 400 "$ISSUING_DIR/private/issuing.key"

openssl req -config "$LAB/config/issuing-ca.cnf" -new -sha384 \
  -key "$ISSUING_DIR/private/issuing.key" -passin env:ISSUING_PASS \
  -out "$ISSUING_DIR/csr/issuing.csr"

openssl ca -config "$LAB/config/root-ca.cnf" -batch -notext -days 1825 \
  -extensions v3_issuing_ca -passin env:ROOT_PASS \
  -in "$ISSUING_DIR/csr/issuing.csr" -out "$ISSUING_DIR/certs/issuing.crt"

cat "$ISSUING_DIR/certs/issuing.crt" "$ROOT_DIR/certs/root.crt" > "$CHAIN"
openssl verify -CAfile "$ROOT_DIR/certs/root.crt" "$ISSUING_DIR/certs/issuing.crt"

log_issuance "ISSUING_CA_SIGNED" "serial=$(openssl x509 -in "$ISSUING_DIR/certs/issuing.crt" -noout -serial | cut -d= -f2)"
"$LAB/scripts/08_publish_crl.sh"
echo; echo "Issuing CA created. NOW: switch the root VM off / move $ROOT_DIR/private to offline storage."
