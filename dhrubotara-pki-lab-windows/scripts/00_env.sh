#!/usr/bin/env bash
# Shared settings and helper functions. Sourced by every script.
set -euo pipefail

LAB="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export LAB
export PKI="$LAB/pki"
export ROOT_DIR="$PKI/root"
export ISSUING_DIR="$PKI/issuing"
export LEAF_DIR="$PKI/leaf"
export CHAIN="$PKI/ca-chain.crt"          # issuing + root (trust anchor bundle)
export CRL_BUNDLE="$PKI/crl-bundle.pem"   # root CRL + issuing CRL (read by nginx)
export ISSUANCE_LOG="$PKI/issuance.log"   # hash-chained, tamper-evident
export LOGS="$LAB/logs"
export RUN="$LAB/run"
export EVID="$LAB/evidence"
export DOMAIN="dhrubotara.test"
export PORTAL_HOST="portal.$DOMAIN"
export UPLOAD_HOST="upload.$DOMAIN"
export PORTAL_PORT=8443
export UPLOAD_PORT=9443
export HTTP_PORT=8080
export SAN="${SAN:-DNS:unset.dhrubotara.test}"   # openssl config needs it defined; 03_issue.sh sets the real value

mkdir -p "$LOGS" "$RUN" "$EVID" "$PKI"

# Read a passphrase from the environment, or prompt (never stored on disk).
need_pass() {  # need_pass VARNAME "prompt"
  local var="$1" prompt="$2"
  if [ -z "${!var:-}" ]; then
    read -r -s -p "$prompt: " val; echo
    export "$var=$val"
  fi
}

log_issuance() {  # append a hash-chained line: <ts>|<event>|<detail>|<prev_hash>
  local event="$1" detail="$2" prev ts line
  touch "$ISSUANCE_LOG"
  prev=$(tail -n 1 "$ISSUANCE_LOG" 2>/dev/null | sha256sum | cut -d' ' -f1)
  ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  line="$ts|$event|$detail|$prev"
  echo "$line" >> "$ISSUANCE_LOG"
}

alert() {  # visible alert + log (stands in for an e-mail/SMS alert to the IT officers)
  echo "[ALERT] $1" | tee -a "$LOGS/alerts.log" >&2
  log_issuance "ALERT" "$1"
}

# Process control that defeats AI/voice impersonation (CR13):
# a sensitive action needs (1) the pre-registered ticket channel,
# (2) two different people. Voice, e-mail and chat are never enough.
require_dual_control() {  # requester approver channel action
  local requester="$1" approver="$2" channel="$3" action="$4"
  if [ "$channel" != "ticket" ]; then
    alert "REFUSED $action: channel '$channel' is not the pre-registered ticket channel (voice/e-mail/chat requests are never sufficient)"
    return 1
  fi
  if [ -z "$requester" ] || [ -z "$approver" ]; then
    alert "REFUSED $action: requester and approver are both required"
    return 1
  fi
  if [ "$requester" = "$approver" ]; then
    alert "REFUSED $action: requester and approver must be different people ($requester)"
    return 1
  fi
  return 0
}
