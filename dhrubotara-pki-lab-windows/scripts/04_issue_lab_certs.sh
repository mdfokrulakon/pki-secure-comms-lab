#!/usr/bin/env bash
# Step 3 - Issue the initial certificates: portal, upload API, 2 branch devices, 1 pathologist.
source "$(dirname "$0")/00_env.sh"
need_pass ISSUING_PASS "ISSUING key passphrase"
I="$LAB/scripts/03_issue.sh"
# requester = IT officer 1 (who raises the ticket), approver = IT officer 2
R="--requester it-officer-1 --approver it-officer-2 --channel ticket"
"$I" server  "$PORTAL_HOST" $R
"$I" server  "$UPLOAD_HOST" $R
"$I" client  branch-mirpur-pc01.$DOMAIN $R
"$I" client  branch-uttara-pc01.$DOMAIN $R
"$I" signing pathologist-01.$DOMAIN $R
echo; echo "Chain check:"
for cn in $PORTAL_HOST $UPLOAD_HOST; do
  openssl verify -CAfile "$ROOT_DIR/certs/root.crt" -untrusted "$ISSUING_DIR/certs/issuing.crt" \
    -purpose sslserver -verify_hostname "$cn" "$LEAF_DIR/$cn/cert.pem"
done
