#!/usr/bin/env bash
# EX5 - SSH certificate authority for administrator access (short-lived certs, no static keys).
# usage: 14_ssh_ca.sh setup | start | stop | login <cert-validity e.g. +1h> [principal] | status
# Runs a private sshd on 127.0.0.1:2222 using its own config - your system sshd is untouched.
source "$(dirname "$0")/00_env.sh"
S="$RUN/ssh"; USERNAME="$(id -un)"; PORT=2222
need() { command -v "$1" >/dev/null || { echo "missing $1 (sudo apt install openssh-server openssh-client)"; exit 77; }; }
SSHD="$(command -v sshd || echo /usr/sbin/sshd)"; [ -x "$SSHD" ] || { echo "sshd not installed (sudo apt install openssh-server; do not enable the system service)"; exit 77; }
need ssh-keygen; need ssh
case "${1:-}" in
setup)
  mkdir -p "$S"; chmod 700 "$S"
  [ -f "$S/ssh_ca" ]    || ssh-keygen -q -t ed25519 -N '' -C "dhrubotara-lab-ssh-ca" -f "$S/ssh_ca"     # lab: unencrypted; real: token/TPM (EX2)
  [ -f "$S/host_key" ]  || ssh-keygen -q -t ed25519 -N '' -f "$S/host_key"
  [ -f "$S/admin_key" ] || ssh-keygen -q -t ed25519 -N '' -C "it-officer-1" -f "$S/admin_key"
  echo "it-officer" > "$S/principals"
  cat > "$S/sshd_config" <<CFG
Port $PORT
ListenAddress 127.0.0.1
HostKey $S/host_key
PidFile $S/sshd.pid
TrustedUserCAKeys $S/ssh_ca.pub
AuthorizedPrincipalsFile $S/principals
AuthorizedKeysFile none
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
PermitRootLogin prohibit-password
UsePAM no
StrictModes no
LogLevel VERBOSE
SyslogFacility AUTH
CFG
  echo "SSH CA set up in $S (static authorized_keys are DISABLED: AuthorizedKeysFile none)";;
start)
  mkdir -p /run/sshd 2>/dev/null || true
  "$SSHD" -f "$S/sshd_config" -E "$LOGS/sshd.log"; sleep 1; echo "sshd (lab) on 127.0.0.1:$PORT";;
stop)  [ -f "$S/sshd.pid" ] && kill "$(cat "$S/sshd.pid")" 2>/dev/null; echo stopped;;
login)  # sign a fresh cert (validity given) and log in with it
  VALID="${2:-+1h}"; PRINC="${3:-it-officer}"
  rm -f "$S/admin_key-cert.pub"
  ssh-keygen -q -s "$S/ssh_ca" -I "it-officer-1-$(date +%s)" -n "$PRINC" -V "$VALID" "$S/admin_key.pub"
  ssh-keygen -L -f "$S/admin_key-cert.pub" | sed -n '1,12p'
  ssh -p $PORT -i "$S/admin_key" -o CertificateFile="$S/admin_key-cert.pub" -o IdentitiesOnly=yes \
      -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=5 \
      "$USERNAME@127.0.0.1" 'echo LOGIN-OK as $(id -un) via SSH certificate';;
static)  # try the same key WITHOUT a certificate (must fail: no static keys accepted)
  ssh -p $PORT -i "$S/admin_key" -o CertificateFile=/dev/null -o IdentitiesOnly=yes \
      -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=5 \
      "$USERNAME@127.0.0.1" 'echo SHOULD-NOT-HAPPEN';;
*) sed -n '2,5p' "$0";;
esac
