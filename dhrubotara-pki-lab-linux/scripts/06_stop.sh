#!/usr/bin/env bash
source "$(dirname "$0")/00_env.sh"
[ -f "$RUN/nginx.pid" ] && nginx -p "$RUN" -c "$RUN/nginx.conf" -s quit 2>/dev/null || true
[ -f "$RUN/api.pid" ] && kill "$(cat "$RUN/api.pid")" 2>/dev/null || true
rm -f "$RUN/api.pid"; echo "Stopped."
