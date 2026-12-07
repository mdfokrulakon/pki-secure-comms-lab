#!/usr/bin/env bash
# CR9 evidence: (1) no private key outside the protected pki/ tree (repo, evidence, reports, docs),
# (2) every key file has restrictive permissions, (3) CA keys are passphrase-encrypted,
# (4) key inventory with public-key fingerprints (prove protection WITHOUT showing keys).
source "$(dirname "$0")/00_env.sh"; set +e +o pipefail
FOUND=0; INV="$EVID/key-inventory.csv"
echo "key_file,owner,permissions,encrypted,public_key_sha256" > "$INV"
echo "== scanning for private keys outside pki/ =="
while IFS= read -r f; do echo "LEAK: private key material in $f"; FOUND=1
done < <(grep -rIl -E -e '-----BEGIN ((EC|RSA|OPENSSH|ENCRYPTED) )?PRIVATE KEY-----' "$LAB" --exclude-dir=pki --exclude-dir=run --exclude-dir=.git 2>/dev/null)
echo "== key inventory =="
while IFS= read -r k; do
  perm=$(stat -c '%a' "$k"); own=$(stat -c '%U' "$k"); enc=no
  grep -q 'ENCRYPTED PRIVATE KEY' "$k" && enc=yes
  case "$k" in
    */root/private/*) crt="$ROOT_DIR/certs/root.crt";; */issuing/private/*) crt="$ISSUING_DIR/certs/issuing.crt";;
    *) crt="$(dirname "$k")/cert.pem";; esac
  fp=$(openssl x509 -in "$crt" -noout -pubkey 2>/dev/null | sha256sum | cut -d' ' -f1)
  echo "${k#$LAB/},$own,$perm,$enc,$fp" >> "$INV"
  if [ "$perm" -gt 600 ]; then echo "WEAK PERMISSIONS ($perm): $k"; FOUND=1; fi
  case "$k" in */root/private/*|*/issuing/private/*) [ $enc = yes ] || { echo "CA KEY NOT ENCRYPTED: $k"; FOUND=1; };; esac
done < <(find "$PKI" -name '*.key' -o -name 'key.pem' 2>/dev/null)
cat "$INV"; [ $FOUND -eq 0 ] && echo "RESULT: no leaks, permissions restrictive, CA keys encrypted"; exit $FOUND
