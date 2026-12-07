#!/usr/bin/env bash
# Validation suite (CR12, Template A7). Positive + negative tests, evidence file + SHA-256 for each.
# Prerequisite: steps 1-5 done and services running (05_start.sh). Run: ./scripts/09_run_tests.sh
source "$(dirname "$0")/00_env.sh"
set +e +o pipefail   # tests handle their own failures
for p in nginx api; do { [ -f "$RUN/$p.pid" ] && kill -0 "$(cat "$RUN/$p.pid")" 2>/dev/null; } || { echo "Service $p is not running - run ./scripts/05_start.sh first"; exit 1; }; done
python3 -c "import reportlab, pyhanko" 2>/dev/null || { echo "Missing Python modules (reportlab, pyhanko). Install: sudo apt install -y python3-reportlab && python3 -m pip install --user --break-system-packages pyHanko"; exit 1; }
need_pass ISSUING_PASS "ISSUING key passphrase"
ROOT="$ROOT_DIR/certs/root.crt"; ISS="$ISSUING_DIR/certs/issuing.crt"
RES="--resolve $PORTAL_HOST:$PORTAL_PORT:127.0.0.1 --resolve $UPLOAD_HOST:$UPLOAD_PORT:127.0.0.1 --resolve $PORTAL_HOST:$HTTP_PORT:127.0.0.1"
ISSUE="$LAB/scripts/03_issue.sh"; OKARGS="--requester it-officer-1 --approver it-officer-2 --channel ticket"
CSV="$EVID/test-results.csv"; echo "id,requirement,description,result,evidence_file,sha256" > "$CSV"
PASS=0; FAIL=0; SKIP=0
count() { python3 -c "import sqlite3;print(sqlite3.connect('$RUN/uploads.db').execute('select count(*) from uploads').fetchone()[0])"; }
upload() { # upload <cert> <key>  -> prints HTTP status (000 = handshake refused)
  echo "x" | curl -s -o /dev/null -w '%{http_code}' --cacert "$CHAIN" --cert "$1" --key "$2" $RES \
    -H 'X-Filename: test.txt' --data-binary @- "https://$UPLOAD_HOST:$UPLOAD_PORT/upload"; }
tc() { local id="$1" req="$2" desc="$3"; shift 3; local f="$EVID/$id.txt" res
  { echo "# $id ($req): $desc"; echo "# run at $(date -u +%FT%TZ)"; } > "$f"
  "$@" >> "$f" 2>&1; rc=$?
  if [ $rc -eq 0 ]; then res=PASS; PASS=$((PASS+1)); elif [ $rc -eq 77 ]; then res=SKIP; SKIP=$((SKIP+1)); else res=FAIL; FAIL=$((FAIL+1)); fi
  echo "$id,$req,\"$desc\",$res,$id.txt,$(sha256sum "$f" | cut -d' ' -f1)" >> "$CSV"
  printf '%-7s %-5s %s\n' "$id" "$res" "$desc"; }

# ---- rogue CA used for "untrusted CA" tests (a separate CA the lab does not trust) ----
R="$RUN/rogue"; mkdir -p "$R"
if [ ! -f "$R/ca.pem" ]; then
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$R/ca.key" 2>/dev/null
  openssl req -x509 -new -key "$R/ca.key" -days 30 -subj "/O=Rogue/CN=Rogue CA" -out "$R/ca.pem" 2>/dev/null
  for kind in server client; do
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$R/$kind.key" 2>/dev/null
    cn=$([ $kind = server ] && echo $PORTAL_HOST || echo branch-rogue-pc01.$DOMAIN)
    eku=$([ $kind = server ] && echo serverAuth || echo clientAuth)
    openssl req -new -key "$R/$kind.key" -subj "/CN=$cn" -out "$R/$kind.csr" 2>/dev/null
    openssl x509 -req -in "$R/$kind.csr" -CA "$R/ca.pem" -CAkey "$R/ca.key" -CAcreateserial -days 30 \
      -extfile <(printf "subjectAltName=DNS:$cn\nextendedKeyUsage=$eku\n") -out "$R/$kind.pem" 2>/dev/null
  done
fi

# ---------------- test bodies ----------------
t_chain_ok()   { openssl verify -CAfile "$ROOT" -untrusted "$ISS" -purpose sslserver -verify_hostname $PORTAL_HOST "$LEAF_DIR/$PORTAL_HOST/cert.pem" | tee /dev/stderr | grep -q ': OK'; }
t_untrusted()  { ! openssl verify -CAfile "$ROOT" -purpose sslserver -verify_hostname $PORTAL_HOST "$R/server.pem" 2>&1 | tee /dev/stderr | grep -q ': OK'; }
t_hostname()   { ! openssl verify -CAfile "$ROOT" -untrusted "$ISS" -purpose sslserver -verify_hostname wrong.$DOMAIN "$LEAF_DIR/$PORTAL_HOST/cert.pem" 2>&1 | tee /dev/stderr | grep -q ': OK'; }
t_no_approval() { "$ISSUE" client branch-noappr-pc01.$DOMAIN --requester it-officer-1 --channel ticket; rc=$?; echo "exit=$rc"; [ $rc -eq 3 ] && [ ! -f "$LEAF_DIR/branch-noappr-pc01.$DOMAIN/cert.pem" ]; }
t_out_of_policy() { "$ISSUE" server evil.example.com $OKARGS; rc=$?; echo "exit=$rc"; [ $rc -eq 4 ] && tail -n 3 "$LOGS/alerts.log" | grep -q 'outside certificate policy'; }
t_wrong_profile() { # branch client cert must not work as a server cert, and a server cert must not work as a client cert
  C="$LEAF_DIR/branch-mirpur-pc01.$DOMAIN/cert.pem"; S="$LEAF_DIR/$PORTAL_HOST/cert.pem"
  ! openssl verify -CAfile "$ROOT" -untrusted "$ISS" -purpose sslserver "$C" 2>&1 | tee /dev/stderr | grep -q ': OK' || return 1
  ! openssl verify -CAfile "$ROOT" -untrusted "$ISS" -purpose sslclient "$S" 2>&1 | tee /dev/stderr | grep -q ': OK'; }
t_expired() { ISSUE_STARTDATE=20260101000000Z ISSUE_ENDDATE=20260102000000Z "$ISSUE" client branch-expired-pc77.$DOMAIN $OKARGS >/dev/null
  b=$(count); L="$LEAF_DIR/branch-expired-pc77.$DOMAIN"; code=$(upload "$L/cert.pem" "$L/key.pem"); a=$(count)
  echo "http=$code records $b -> $a"; echo "nginx log:"; grep -i 'verify\|certificate' "$LOGS/nginx-error.log" | tail -n 2
  [ "$code" != "201" ] && [ "$b" = "$a" ]; }
t_revoked() { "$ISSUE" client branch-revoked-pc88.$DOMAIN $OKARGS >/dev/null; L="$LEAF_DIR/branch-revoked-pc88.$DOMAIN"
  c1=$(upload "$L/cert.pem" "$L/key.pem"); echo "before revocation: http=$c1"
  "$LAB/scripts/07_revoke.sh" branch-revoked-pc88.$DOMAIN $OKARGS --reason keyCompromise >/dev/null 2>&1; sleep 1
  b=$(count); c2=$(upload "$L/cert.pem" "$L/key.pem"); a=$(count); echo "after revocation: http=$c2 records $b -> $a"
  grep -i 'revoked' "$LOGS/nginx-error.log" | tail -n 1
  [ "$c1" = "201" ] && [ "$c2" != "201" ] && [ "$b" = "$a" ]; }
t_untrusted_client() { b=$(count); code=$(upload "$R/client.pem" "$R/client.key"); a=$(count); echo "http=$code records $b -> $a"; [ "$code" != "201" ] && [ "$b" = "$a" ]; }
t_server_as_client() { S="$LEAF_DIR/$UPLOAD_HOST"; b=$(count); code=$(upload "$S/cert.pem" "$S/key.pem"); a=$(count); echo "http=$code records $b -> $a"; [ "$code" != "201" ] && [ "$b" = "$a" ]; }
t_no_client_cert() { b=$(count); code=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$CHAIN" $RES --data x "https://$UPLOAD_HOST:$UPLOAD_PORT/upload"); a=$(count); echo "http=$code records $b -> $a"; [ "$code" != "201" ] && [ "$b" = "$a" ]; }
t_valid_upload() { L="$LEAF_DIR/branch-mirpur-pc01.$DOMAIN"; b=$(count); code=$(upload "$L/cert.pem" "$L/key.pem"); a=$(count); echo "http=$code records $b -> $a"; [ "$code" = "201" ] && [ $((a-b)) -eq 1 ]; }
refused() { echo | openssl s_client -connect 127.0.0.1:$PORTAL_PORT -servername $PORTAL_HOST "$@" 2>&1 | tee /dev/stderr | grep -qE 'Cipher is \(NONE\)|no protocols available|alert (protocol version|handshake failure)'; }
t_legacy_tls() { refused -tls1 -cipher 'DEFAULT:@SECLEVEL=0' || return 1; refused -tls1_1 -cipher 'DEFAULT:@SECLEVEL=0'; }
t_weak_suite() { refused -tls1_2 -cipher 'AES128-SHA:@SECLEVEL=0' || return 1; refused -tls1_2 -cipher 'ECDHE-RSA-AES128-SHA:DES-CBC3-SHA:@SECLEVEL=0'; }
t_portal_tls13() { out=$(echo | openssl s_client -connect 127.0.0.1:$PORTAL_PORT -servername $PORTAL_HOST -CAfile "$CHAIN" -verify_hostname $PORTAL_HOST 2>&1); echo "$out" | grep -E 'Protocol|Cipher is|Verify return'
  echo "$out" | grep -q 'TLSv1.3' && echo "$out" | grep -q 'Verify return code: 0' || return 1
  h=$(curl -sI --cacert "$CHAIN" $RES https://$PORTAL_HOST:$PORTAL_PORT/); echo "$h" | grep -i strict-transport-security || return 1
  r=$(curl -sI $RES http://$PORTAL_HOST:$HTTP_PORT/ | head -n 2); echo "$r"; echo "$r" | grep -q '301'; }
t_expiry_warning() { "$ISSUE" client branch-shortlived-pc66.$DOMAIN $OKARGS --days 10 >/dev/null; WARN_DAYS=30 "$LAB/scripts/10_expiry_monitor.sh" | grep -E 'WARNING|EXPIRED'; "$LAB/scripts/10_expiry_monitor.sh" >/dev/null; [ $? -ne 0 ] && "$LAB/scripts/10_expiry_monitor.sh" | grep -c "WARNING  branch-shortlived-pc66" | grep -qx 1; }
t_ai_threat() { # "urgent" voice request from the 'managing director' -> must be refused by process control
  "$ISSUE" server portal2.$DOMAIN --requester managing-director --approver managing-director --channel voice; r1=$?
  "$ISSUE" server portal2.$DOMAIN --requester it-officer-1 --approver it-officer-2 --channel voice; r2=$?
  "$LAB/scripts/07_revoke.sh" branch-uttara-pc01.$DOMAIN --requester managing-director --channel voice; r3=$?
  echo "exit codes: urgent-voice-issue=$r1 voice-with-two-names=$r2 voice-revocation=$r3"
  tail -n 3 "$LOGS/alerts.log"
  L="$LEAF_DIR/branch-uttara-pc01.$DOMAIN"; c=$(upload "$L/cert.pem" "$L/key.pem"); echo "uttara branch still accepted: http=$c"
  [ $r1 -eq 3 ] && [ $r2 -eq 3 ] && [ $r3 -eq 3 ] && [ ! -f "$LEAF_DIR/portal2.$DOMAIN/cert.pem" ] && [ "$c" = "201" ]; }

# ---------------- report signing (CR8) ----------------
VER="$LAB/scripts/12_verify_report.sh"
mkreport() { "$LAB/scripts/11_sign_report.sh" "$1" "$2" "$3" >/dev/null 2>&1; echo "$LAB/reports/$1.signed.pdf"; }
t_report_genuine() { f=$(mkreport P-1001 REACTIVE pathologist-01); [ -f "$f" ] || { echo "signed report was not created"; return 1; }; "$VER" "$f"; }
t_report_modified() { f=$(mkreport P-1002 REACTIVE pathologist-01); [ -f "$f" ] || { echo "signed report was not created"; return 1; }
  "$VER" "$f" >/dev/null || { echo "precondition failed: the ORIGINAL signed report does not verify"; return 1; }
  python3 - "$f" <<'PY'
import sys; b=open(sys.argv[1],'rb').read(); assert b'REACTIVE' in b
open(sys.argv[1].replace('.signed','.tampered'),'wb').write(b.replace(b'REACTIVE',b'NORMAL  '))
PY
  out=$("$VER" "${f/.signed/.tampered}"); rc=$?; echo "$out"; [ $rc -ne 0 ] && echo "$out" | grep -q 'INVALID: document was modified'; }
t_report_revoked() { "$ISSUE" signing pathologist-03.$DOMAIN $OKARGS >/dev/null; f=$(mkreport P-1003 REACTIVE pathologist-03)
  [ -f "$f" ] || { echo "signed report was not created"; return 1; }
  "$VER" "$f" >/dev/null || { echo "precondition failed: report must verify BEFORE revocation"; return 1; }
  echo "before revocation: GENUINE"; "$LAB/scripts/07_revoke.sh" pathologist-03.$DOMAIN $OKARGS >/dev/null 2>&1
  out=$("$VER" "$f"); rc=$?; echo "$out"; [ $rc -ne 0 ] && echo "$out" | grep -q 'REVOKED'; }
t_report_wrong_profile() { C="$LEAF_DIR/branch-mirpur-pc01.$DOMAIN"; rm -f "$RUN/wp.pdf" "$RUN/wp.signed.pdf"
  python3 "$LAB/tools/pdf_tool.py" make "$RUN/wp.pdf" P-1004 REACTIVE
  python3 "$LAB/tools/pdf_tool.py" sign "$RUN/wp.pdf" "$RUN/wp.signed.pdf" "$C/cert.pem" "$C/key.pem" "$ISS" "branch-pc"
  [ -f "$RUN/wp.signed.pdf" ] || { echo "signed file was not created"; return 1; }
  out=$("$VER" "$RUN/wp.signed.pdf"); rc=$?; echo "$out"; [ $rc -ne 0 ] && echo "$out" | grep -q 'INVALID: signer not trusted'; }
# ---------------- TLS scan, key hygiene, capture ----------------
t_tls_scan() { "$LAB/scripts/16_tls_scan.sh"; }
t_key_hygiene() { "$LAB/scripts/17_secret_scan.sh"; }
t_capture() { if [ "$(id -u)" -eq 0 ]; then "$LAB/scripts/18_capture_demo.sh"
  elif sudo -n true 2>/dev/null; then sudo -n "$LAB/scripts/18_capture_demo.sh"
  else echo "tcpdump needs root: run 'sudo -v' first (or run this suite with sudo -E)"; return 77; fi; }
# ---------------- EX4 issuance transparency ----------------
t_audit_ok() { "$LAB/scripts/13_issuance_audit.sh" | tee /dev/stderr | grep -q 'log chain OK'; }
t_audit_tamper() { cp "$ISSUANCE_LOG" "$RUN/log.copy"; sed -i '2s/ISSUING_CA_SIGNED/ISSUING_CA_FORGED/' "$RUN/log.copy"
  AUDIT_LOG="$RUN/log.copy" "$LAB/scripts/13_issuance_audit.sh"; [ $? -eq 1 ]; }
t_audit_unlogged() { # an insider with the CA key bypasses the workflow and signs a cert directly with openssl
  K="$RUN/sneaky.key"; openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$K" 2>/dev/null
  openssl req -new -key "$K" -subj "/CN=branch-sneaky-pc13.$DOMAIN" -out "$RUN/sneaky.csr" 2>/dev/null
  openssl ca -config "$LAB/config/issuing-ca.cnf" -batch -notext -extensions client_cert -days 30 -passin env:ISSUING_PASS \
     -in "$RUN/sneaky.csr" -out "$RUN/sneaky.pem" 2>>"$LOGS/openssl-ca.log"
  "$LAB/scripts/13_issuance_audit.sh"; rc=$?; echo "audit exit=$rc"; tail -n 2 "$LOGS/alerts.log"
  # response: revoke the rogue certificate (dual control) - serial based
  openssl ca -config "$LAB/config/issuing-ca.cnf" -revoke "$RUN/sneaky.pem" -crl_reason keyCompromise -passin env:ISSUING_PASS 2>>"$LOGS/openssl-ca.log"
  "$LAB/scripts/08_publish_crl.sh" >/dev/null 2>&1
  [ $rc -eq 2 ] && grep -q 'UNLOGGED-ISSUANCE' "$LOGS/alerts.log"; }
# ---------------- EX5 SSH CA ----------------
SSHC="$LAB/scripts/14_ssh_ca.sh"
ssh_up() { "$SSHC" setup >/dev/null 2>&1; "$SSHC" stop >/dev/null 2>&1; "$SSHC" start >/dev/null 2>&1; sleep 1; }
t_ssh_ok() { ssh_up; "$SSHC" login +1h it-officer | tee /dev/stderr | grep -q 'LOGIN-OK'; }
t_ssh_expired() { out=$("$SSHC" login -2h:-1h it-officer 2>&1); rc=$?; echo "$out" | tail -n 3; [ $rc -ne 0 ] && ! echo "$out" | grep -q LOGIN-OK; }
t_ssh_static() { out=$("$SSHC" static 2>&1); rc=$?; echo "$out" | tail -n 2; [ $rc -ne 0 ] && ! echo "$out" | grep -q SHOULD-NOT; }
t_ssh_principal() { out=$("$SSHC" login +1h wrong-principal 2>&1); rc=$?; echo "$out" | tail -n 2; [ $rc -ne 0 ] && ! echo "$out" | grep -q LOGIN-OK; }
t_pq() { "$LAB/scripts/15_pq_inventory.sh" && [ "$(($(wc -l < "$EVID/crypto-inventory.csv")-1))" -ge 10 ]; }

echo "== Running validation suite ($(date -u +%FT%TZ)) =="
tc TC-01 CR4  "Valid chain accepted for portal certificate (+ hostname)" t_chain_ok
tc TC-02 CR4  "Certificate from untrusted (rogue) CA rejected" t_untrusted
tc TC-03 CR3  "Hostname mismatch rejected" t_hostname
tc TC-04 CR4  "Issuance without second approver refused" t_no_approval
tc TC-05 CR4  "Issuance outside certificate policy (real domain name) refused + alert" t_out_of_policy
tc TC-06 CR4  "Wrong profile: client cert not valid as server cert, and vice versa" t_wrong_profile
tc TC-07 CR6  "mTLS: valid branch certificate accepted, upload stored" t_valid_upload
tc TC-08 CR6  "mTLS: missing client certificate refused, nothing stored" t_no_client_cert
tc TC-09 CR6  "mTLS: client certificate from untrusted CA refused, nothing stored" t_untrusted_client
tc TC-10 CR6  "mTLS: wrong-profile (server) certificate used as client refused" t_server_as_client
tc TC-11 CR6  "mTLS: expired client certificate refused, nothing stored" t_expired
tc TC-12 CR7  "Revoked client certificate refused after CRL publish, nothing stored" t_revoked
tc TC-13 CR7  "Expiry warning raised ahead of expiry" t_expiry_warning
tc TC-14 CR5  "Legacy TLS 1.0 and 1.1 refused" t_legacy_tls
tc TC-15 CR5  "Weak / non-AEAD / non-forward-secret suites refused" t_weak_suite
tc TC-16 CR5  "Portal negotiates TLS 1.3, HSTS present, HTTP redirects to HTTPS" t_portal_tls13
tc TC-17 CR13 "AI-driven threat: urgent voice request for issuance/revocation blocked by process control" t_ai_threat
tc TC-18 CR8  "Genuine signed report verifies" t_report_genuine
tc TC-19 CR8  "Modified copy of a signed report shown as INVALID" t_report_modified
tc TC-20 CR8  "Report signed with a revoked pathologist key is FLAGGED" t_report_revoked
tc TC-21 CR4  "Wrong profile: TLS client certificate cannot sign reports" t_report_wrong_profile
tc TC-22 CR5  "TLS configuration scan: nothing accepted below policy" t_tls_scan
tc TC-23 CR9  "No private key outside pki/, restrictive permissions, CA keys encrypted" t_key_hygiene
tc TC-24 EX4  "Issuance log hash chain verifies" t_audit_ok
tc TC-25 EX4  "Edited issuance log detected (tamper evidence)" t_audit_tamper
tc TC-26 EX4  "Out-of-policy issuance (bypassing workflow) triggers an alert" t_audit_unlogged
tc TC-27 EX5  "SSH: login with short-lived SSH certificate works" t_ssh_ok
tc TC-28 EX5  "SSH: expired SSH certificate rejected" t_ssh_expired
tc TC-29 EX5  "SSH: static key without certificate rejected (static keys removed)" t_ssh_static
tc TC-30 EX5  "SSH: certificate with wrong principal rejected" t_ssh_principal
tc TC-31 EX3  "PQ: crypto inventory complete; hybrid group negotiated or limitation evidenced" t_pq
tc TC-32 CR12 "Traffic capture: mTLS upload payload not visible on the wire" t_capture
echo; echo "PASS=$PASS FAIL=$FAIL SKIP=$SKIP   (results: $CSV)"
echo "SKIP = prerequisite missing on this machine (install it and re-run; SKIP is NOT a pass)."
[ $FAIL -eq 0 ]
