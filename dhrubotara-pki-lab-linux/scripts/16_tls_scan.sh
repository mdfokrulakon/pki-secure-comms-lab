#!/usr/bin/env bash
# CR5 - TLS configuration scan: tries every protocol version and every cipher suite OpenSSL knows
# against the portal and lists what the server ACCEPTS. Policy violations -> exit 1.
# (protocol/cipher policy is set once at http{} level in nginx, so it covers the upload API too.)
source "$(dirname "$0")/00_env.sh"; set +e +o pipefail
OUT="$EVID/tls-scan.txt"; : > "$OUT"
ALLOWED12="ECDHE-ECDSA-AES256-GCM-SHA384 ECDHE-ECDSA-AES128-GCM-SHA256 ECDHE-ECDSA-CHACHA20-POLY1305"
ALLOWED13="TLS_AES_256_GCM_SHA384 TLS_AES_128_GCM_SHA256 TLS_CHACHA20_POLY1305_SHA256"
try() { echo | timeout 5 openssl s_client -connect 127.0.0.1:$PORTAL_PORT -servername "$PORTAL_HOST" "$@" 2>&1; }
accepted=(); BAD=0
for proto in tls1 tls1_1 tls1_2; do
  for c in $(openssl ciphers 'ALL:COMPLEMENTOFALL:@SECLEVEL=0' | tr ':' ' '); do
    o=$(try -$proto -cipher "$c:@SECLEVEL=0"); got=$(echo "$o" | sed -n 's/^ *Cipher *: *//p;s/.*Cipher is \(.*\)/\1/p' | head -1)
    if [ -n "$got" ] && [ "$got" != "(NONE)" ] && [ "$got" != "0000" ]; then accepted+=("$proto:$got"); fi
  done
done
for s in $ALLOWED13 TLS_AES_128_CCM_SHA256 TLS_AES_128_CCM_8_SHA256; do
  o=$(try -tls1_3 -ciphersuites "$s"); got=$(echo "$o" | sed -n 's/^ *Cipher *: *//p' | head -1)
  if [ -n "$got" ] && [ "$got" != "0000" ] && [ "$got" != "(NONE)" ]; then accepted+=("tls1_3:$got"); fi
done
echo "# TLS scan of portal $(date -u +%FT%TZ) - $(openssl version)" >> "$OUT"
echo "ACCEPTED (protocol:suite):" >> "$OUT"
for a in "${accepted[@]}"; do
  proto="${a%%:*}"; suite="${a#*:}"; ok=0
  case "$proto" in tls1_2) [[ " $ALLOWED12 " == *" $suite "* ]] && ok=1;; tls1_3) [[ " $ALLOWED13 " == *" $suite "* ]] && ok=1;; esac
  if [ $ok -eq 1 ]; then echo "  OK        $a" >> "$OUT"; else echo "  VIOLATION $a" >> "$OUT"; BAD=1; fi
done
[ ${#accepted[@]} -eq 0 ] && { echo "  (nothing accepted - is the portal running?)" >> "$OUT"; BAD=1; }
echo "Policy: TLS1.3 (3 AEAD suites) + TLS1.2 (3 ECDHE-ECDSA AEAD suites) only. TLS1.0/1.1/SSL and CBC/RC4/3DES/RSA-kex refused." >> "$OUT"
cat "$OUT"; exit $BAD
