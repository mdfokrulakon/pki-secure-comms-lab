#!/usr/bin/env bash
# Expiry monitoring (CR7). Run daily from cron. Warns N days ahead (default 30), also checks the CRL.
# cron example:  0 7 * * * /path/to/scripts/10_expiry_monitor.sh >> /path/to/logs/expiry.log
source "$(dirname "$0")/00_env.sh"
WARN_DAYS="${WARN_DAYS:-30}"; STATUS=0
now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
check() {  # label file
  local label="$1" f="$2" end
  end=$(openssl x509 -in "$f" -noout -enddate | cut -d= -f2)
  if ! openssl x509 -in "$f" -noout -checkend 0 >/dev/null; then
    echo "$now EXPIRED  $label (notAfter $end)"; STATUS=2
  elif ! openssl x509 -in "$f" -noout -checkend $((WARN_DAYS*86400)) >/dev/null; then
    echo "$now WARNING  $label expires within ${WARN_DAYS} days (notAfter $end)"; if [ $STATUS -eq 0 ]; then STATUS=1; fi
  else echo "$now OK       $label (notAfter $end)"; fi
}
check "root CA" "$ROOT_DIR/certs/root.crt"
check "issuing CA" "$ISSUING_DIR/certs/issuing.crt"
for f in "$LEAF_DIR"/*/cert.pem; do [ -f "$f" ] && check "$(basename "$(dirname "$f")")" "$f"; done
# CRL freshness: an expired CRL makes mutual TLS reject EVERY branch (fail closed).
if openssl crl -in "$ISSUING_DIR/crl/issuing.crl" -noout -nextupdate >/dev/null 2>&1; then
  nu=$(openssl crl -in "$ISSUING_DIR/crl/issuing.crl" -noout -nextupdate | cut -d= -f2)
  if [ "$(date -u -d "$nu" +%s)" -lt $(( $(date -u +%s) + 2*86400 )) ]; then
    echo "$now WARNING  issuing CRL nextUpdate $nu - republish with 08_publish_crl.sh"; if [ $STATUS -eq 0 ]; then STATUS=1; fi
  else echo "$now OK       issuing CRL (nextUpdate $nu)"; fi
fi
exit $STATUS
