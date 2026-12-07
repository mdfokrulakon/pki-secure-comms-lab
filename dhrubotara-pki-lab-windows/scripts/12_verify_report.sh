#!/usr/bin/env bash
# Verify a signed report (what a doctor/employer's IT contact would run). Exit 0 = GENUINE.
# usage: 12_verify_report.sh <report.signed.pdf>
source "$(dirname "$0")/00_env.sh"
exec python3 "$LAB/tools/pdf_tool.py" verify "${1:?signed pdf}" "$ROOT_DIR/certs/root.crt" "$ISSUING_DIR/certs/issuing.crt" "$CRL_BUNDLE"
