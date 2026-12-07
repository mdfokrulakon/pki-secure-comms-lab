#!/usr/bin/env bash
# Revoke a certificate (dual control, ticket channel) and publish the CRL.
# usage: 07_revoke.sh <common-name> --requester A --approver B [--channel ticket] [--reason keyCompromise]
source "$(dirname "$0")/00_env.sh"
CN="${1:-}"; shift || { sed -n '2,3p' "$0"; exit 2; }
REQUESTER=""; APPROVER=""; CHANNEL="ticket"; REASON="keyCompromise"
while [ $# -gt 0 ]; do
  case "$1" in
    --requester) REQUESTER="$2"; shift 2;; --approver) APPROVER="$2"; shift 2;;
    --channel) CHANNEL="$2"; shift 2;;     --reason) REASON="$2"; shift 2;;
    *) echo "unknown option $1"; exit 2;;
  esac
done
require_dual_control "$REQUESTER" "$APPROVER" "$CHANNEL" "revoke $CN" || exit 3
[ -f "$LEAF_DIR/$CN/cert.pem" ] || { echo "no such certificate: $CN"; exit 4; }
need_pass ISSUING_PASS "ISSUING key passphrase"
openssl ca -config "$LAB/config/issuing-ca.cnf" -revoke "$LEAF_DIR/$CN/cert.pem" \
  -crl_reason "$REASON" -passin env:ISSUING_PASS 2>>"$LOGS/openssl-ca.log"
log_issuance "REVOKED" "cn=$CN reason=$REASON requester=$REQUESTER approver=$APPROVER"
"$LAB/scripts/08_publish_crl.sh"
