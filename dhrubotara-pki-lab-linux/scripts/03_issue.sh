#!/usr/bin/env bash
# Issue a certificate under the certificate policy.
# usage: 03_issue.sh <server|client|signing> <common-name> --requester A --approver B [--channel ticket] [--days N]
# Policy enforced here (CR4, CR13): dual control, ticket channel only, naming rules, max validity.
source "$(dirname "$0")/00_env.sh"

PROFILE="${1:-}"; CN="${2:-}"; shift 2 || { sed -n '2,4p' "$0"; exit 2; }
REQUESTER=""; APPROVER=""; CHANNEL="ticket"; DAYS=""
while [ $# -gt 0 ]; do
  case "$1" in
    --requester) REQUESTER="$2"; shift 2;;
    --approver)  APPROVER="$2";  shift 2;;
    --channel)   CHANNEL="$2";   shift 2;;
    --days)      DAYS="$2";      shift 2;;
    *) echo "unknown option $1"; exit 2;;
  esac
done

case "$PROFILE" in
  server)  MAXDAYS=90;  EXT=server_cert;  NAME_RE='^[a-z0-9.-]+\.dhrubotara\.test$';;
  client)  MAXDAYS=90;  EXT=client_cert;  NAME_RE='^branch-[a-z0-9]+-pc[0-9]+\.dhrubotara\.test$';;
  signing) MAXDAYS=365; EXT=signing_cert; NAME_RE='^(pathologist-[0-9]+|organisation-seal)\.dhrubotara\.test$';;
  *) echo "profile must be server|client|signing"; exit 2;;
esac
DAYS="${DAYS:-$MAXDAYS}"

# ---- policy gate -----------------------------------------------------------
require_dual_control "$REQUESTER" "$APPROVER" "$CHANNEL" "issue $PROFILE $CN" || exit 3
if ! [[ "$CN" =~ $NAME_RE ]]; then
  alert "REFUSED issue $PROFILE: name '$CN' is outside certificate policy (pattern $NAME_RE)"; exit 4
fi
# TEST_ONLY back-dating (used by the test suite to create an already-expired certificate)
if [ -z "${ISSUE_ENDDATE:-}" ] && [ "$DAYS" -gt "$MAXDAYS" ]; then
  alert "REFUSED issue $PROFILE $CN: validity ${DAYS}d exceeds policy maximum ${MAXDAYS}d"; exit 5
fi

need_pass ISSUING_PASS "ISSUING key passphrase"

# ---- the requester generates the key; only the CSR travels to the CA --------
OUT="$LEAF_DIR/$CN"; mkdir -p "$OUT"; chmod 700 "$OUT"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$OUT/key.pem"; chmod 600 "$OUT/key.pem"
openssl req -new -sha256 -key "$OUT/key.pem" -out "$OUT/csr.pem" \
  -subj "/C=BD/O=Dhrubotara Diagnostics Ltd (Lab)/OU=$PROFILE/CN=$CN"

export SAN="DNS:$CN"
DATE_ARGS=()
[ -n "${ISSUE_STARTDATE:-}" ] && DATE_ARGS+=(-startdate "$ISSUE_STARTDATE")
if [ -n "${ISSUE_ENDDATE:-}" ]; then DATE_ARGS+=(-enddate "$ISSUE_ENDDATE"); else DATE_ARGS+=(-days "$DAYS"); fi

openssl ca -config "$LAB/config/issuing-ca.cnf" -batch -notext -extensions "$EXT" \
  "${DATE_ARGS[@]}" -passin env:ISSUING_PASS -in "$OUT/csr.pem" -out "$OUT/cert.pem" 2>>"$LOGS/openssl-ca.log"

cat "$OUT/cert.pem" "$ISSUING_DIR/certs/issuing.crt" > "$OUT/fullchain.pem"
SERIAL=$(openssl x509 -in "$OUT/cert.pem" -noout -serial | cut -d= -f2)
log_issuance "ISSUED" "profile=$PROFILE cn=$CN serial=$SERIAL days=$DAYS requester=$REQUESTER approver=$APPROVER channel=$CHANNEL"
echo "Issued $PROFILE certificate for $CN (serial $SERIAL) -> $OUT/"
