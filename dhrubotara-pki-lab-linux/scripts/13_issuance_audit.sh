#!/usr/bin/env bash
# EX4 - Issuance transparency (modelled on Certificate Transparency, simplified).
# 1) verifies the hash chain of the append-only issuance log (tamper evidence)
# 2) reconciles the CA database with the log: any certificate the CA holds that has NO approved
#    log entry was issued outside policy -> ALERT.   Run from cron every 5 minutes.
# exit: 0 ok | 1 log tampered | 2 out-of-policy issuance found
source "$(dirname "$0")/00_env.sh"
LOGF="${AUDIT_LOG:-$ISSUANCE_LOG}"; RC=0
[ -f "$LOGF" ] || { echo "no log"; exit 1; }
prev=$(printf '' | sha256sum | cut -d' ' -f1); n=0
while IFS= read -r line; do
  n=$((n+1)); stored="${line##*|}"
  if [ "$stored" != "$prev" ]; then echo "TAMPER DETECTED at log line $n (hash chain broken)"; exit 1; fi
  prev=$(printf '%s\n' "$line" | sha256sum | cut -d' ' -f1)
done < "$LOGF"
echo "log chain OK ($n entries, head=$prev)"
[ -n "${AUDIT_LOG:-}" ] && exit 0      # chain-only mode (used by the tamper test)
awk -F'\t' '$1=="V"{print toupper($4)}' "$ISSUING_DIR/index.txt" | while read -r serial; do
  if ! grep -q "|ISSUED|.*serial=$serial " "$LOGF"; then
    if ! grep -q "UNLOGGED-ISSUANCE serial=$serial" "$LOGF"; then
      alert "UNLOGGED-ISSUANCE serial=$serial exists in CA database with no approved issuance record (issued outside policy)"
    fi
    echo "OUT-OF-POLICY serial=$serial"; echo 2 > "$RUN/audit.rc"
  fi
done
if [ -f "$RUN/audit.rc" ]; then rm -f "$RUN/audit.rc"; exit 2; fi
echo "reconciliation OK: every valid certificate has an approved issuance record"
