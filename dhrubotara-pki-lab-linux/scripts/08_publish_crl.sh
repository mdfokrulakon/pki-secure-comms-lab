#!/usr/bin/env bash
# Regenerate the issuing CRL (valid 7 days) and rebuild the bundle nginx reads.
# MUST be re-run at least weekly (see 10_expiry_monitor.sh): an expired CRL makes mTLS fail closed.
source "$(dirname "$0")/00_env.sh"
need_pass ISSUING_PASS "ISSUING key passphrase"
openssl ca -config "$LAB/config/issuing-ca.cnf" -gencrl -passin env:ISSUING_PASS \
  -out "$ISSUING_DIR/crl/issuing.crl" 2>>"$LOGS/openssl-ca.log"
cat "$ISSUING_DIR/crl/issuing.crl" "$ROOT_DIR/crl/root.crl" > "$CRL_BUNDLE"
log_issuance "CRL_PUBLISHED" "issuing_crl_next_update=$(openssl crl -in "$ISSUING_DIR/crl/issuing.crl" -noout -nextupdate | cut -d= -f2)"
# apply immediately if the services are running
if [ -f "$RUN/nginx.pid" ] && kill -0 "$(cat "$RUN/nginx.pid")" 2>/dev/null; then
  nginx -p "$RUN" -c "$RUN/nginx.conf" -s reload && echo "nginx reloaded with new CRL"
fi
echo "CRL published."
