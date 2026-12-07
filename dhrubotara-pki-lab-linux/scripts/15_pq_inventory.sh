#!/usr/bin/env bash
# EX3 - Post-quantum readiness: cryptographic inventory + hybrid key-exchange probe.
# Output: evidence/crypto-inventory.csv and evidence/pq-probe.txt
source "$(dirname "$0")/00_env.sh"; set +e +o pipefail
CSV="$EVID/crypto-inventory.csv"
echo "item,algorithm,key_size_or_curve,signature_or_hash,valid_until,quantum_vulnerable,pq_migration_target" > "$CSV"
inv() { local label="$1" f="$2" alg bits sig end
  alg=$(openssl x509 -in "$f" -noout -text | awk '/Public Key Algorithm/{print $NF;exit}')
  t=$(openssl x509 -in "$f" -noout -text); curve=$(echo "$t" | sed -n 's/.*ASN1 OID: *//p' | head -1)
  bits="${curve:+$curve }$(echo "$t" | sed -n 's/.*Public-Key: (\([0-9]*\) bit).*/\1-bit/p' | head -1)"
  sig=$(openssl x509 -in "$f" -noout -text | awk '/Signature Algorithm/{print $NF;exit}')
  end=$(openssl x509 -in "$f" -noout -enddate | cut -d= -f2)
  echo "$label,$alg,$bits,$sig,\"$end\",YES (Shor),ML-DSA (FIPS 204) / SLH-DSA (FIPS 205)" >> "$CSV"; }
inv "root CA" "$ROOT_DIR/certs/root.crt"; inv "issuing CA" "$ISSUING_DIR/certs/issuing.crt"
for f in "$LEAF_DIR"/*/cert.pem; do [ -f "$f" ] && inv "$(basename "$(dirname "$f")")" "$f"; done
echo "TLS key exchange (portal),X25519 / secp256r1 (ECDHE),128-bit classical,AEAD AES-GCM/ChaCha20,n/a,YES (Shor; harvest-now-decrypt-later risk),X25519MLKEM768 hybrid (FIPS 203)" >> "$CSV"
echo "TLS symmetric,AES-256-GCM / AES-128-GCM / ChaCha20-Poly1305,256/128,n/a,n/a,NO (Grover halves strength; 128-bit acceptable, prefer 256),keep AES-256" >> "$CSV"
echo "SSH CA,ed25519,256,ed25519,n/a,YES (Shor),ML-DSA when OpenSSH supports it" >> "$CSV"
echo "PDF report signatures,ECDSA P-256,256,SHA-256,n/a,YES (Shor; long-lived reports),ML-DSA / SLH-DSA + RFC 3161 timestamp" >> "$CSV"
echo "Inventory written: $CSV ($(($(wc -l < "$CSV")-1)) items)"
P="$EVID/pq-probe.txt"; { echo "# PQ hybrid key-exchange probe $(date -u +%FT%TZ)"; openssl version
  echo "# KEM algorithms known to this OpenSSL:"; openssl list -kem-algorithms 2>&1 | head -5
  for g in X25519MLKEM768 X25519; do
    echo "# s_client -groups $g -> portal"
    out=$(echo | openssl s_client -connect 127.0.0.1:$PORTAL_PORT -servername "$PORTAL_HOST" -groups "$g" -CAfile "$CHAIN" 2>&1)
    echo "$out" | grep -E "Negotiated TLS1.3 group|Server Temp Key|error|Unknown|unsupported|Protocol  " | head -4
  done; } | tee "$P"
if grep -q "Negotiated TLS1.3 group: X25519MLKEM768" "$P"; then echo "RESULT: hybrid post-quantum group NEGOTIATED"
else echo "RESULT: LIMITATION - this OpenSSL/nginx build cannot negotiate X25519MLKEM768 (needs OpenSSL >= 3.5). Evidence above. Plan: upgrade, then PQ_HYBRID=1 ./05_start.sh" | tee -a "$P"; fi
