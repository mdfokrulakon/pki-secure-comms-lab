#!/usr/bin/env bash
# Start the lab services: nginx (portal :8443, mTLS upload :9443, http :8080) + upload API (:8081).
# Everything binds to 127.0.0.1 only - nothing is exposed to your network.
source "$(dirname "$0")/00_env.sh"
mkdir -p "$RUN/tmp"
gen() {  # gen <ecdh-curve-list>
  sed -e "s|@ECDH@|$1|g" -e "s|@RUN@|$RUN|g" -e "s|@LOGS@|$LOGS|g" -e "s|@LAB@|$LAB|g" -e "s|@LEAF@|$LEAF_DIR|g" \
    -e "s|@CHAIN@|$CHAIN|g" -e "s|@CRL_BUNDLE@|$CRL_BUNDLE|g" \
    -e "s|@PORTAL_HOST@|$PORTAL_HOST|g" -e "s|@UPLOAD_HOST@|$UPLOAD_HOST|g" \
    -e "s|@PORTAL_PORT@|$PORTAL_PORT|g" -e "s|@UPLOAD_PORT@|$UPLOAD_PORT|g" -e "s|@HTTP_PORT@|$HTTP_PORT|g" \
    "$LAB/config/nginx.conf.template" > "$RUN/nginx.conf"; }
CLASSIC="X25519:prime256v1:secp384r1"
gen "$CLASSIC"
if [ "${PQ_HYBRID:-0}" = "1" ]; then   # EX3: hybrid PQ key exchange (needs OpenSSL >= 3.5). If unsupported nginx may silently ignore the group, so ALWAYS confirm with 15_pq_inventory.sh what was really negotiated
  gen "X25519MLKEM768:$CLASSIC"
  if ! nginx -p "$RUN" -c "$RUN/nginx.conf" -t >/dev/null 2>&1; then
    echo "NOTE: this nginx/OpenSSL cannot use X25519MLKEM768 - falling back to classical groups (limitation, see 15_pq_inventory.sh)"
    gen "$CLASSIC"
  fi
fi
nginx -p "$RUN" -c "$RUN/nginx.conf" -t
if [ -f "$RUN/api.pid" ] && kill -0 "$(cat "$RUN/api.pid")" 2>/dev/null; then echo "API already running"; else
  nohup python3 "$LAB/app/upload_api.py" >> "$LOGS/upload-app.out" 2>&1 & echo $! > "$RUN/api.pid"
fi
if [ -f "$RUN/nginx.pid" ] && kill -0 "$(cat "$RUN/nginx.pid")" 2>/dev/null; then
  nginx -p "$RUN" -c "$RUN/nginx.conf" -s reload
else
  nginx -p "$RUN" -c "$RUN/nginx.conf"
fi
sleep 1; echo "Services up. Portal: https://$PORTAL_HOST:$PORTAL_PORT  Upload: https://$UPLOAD_HOST:$UPLOAD_PORT/upload"
