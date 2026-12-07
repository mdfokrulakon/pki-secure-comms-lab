#!/usr/bin/env bash
# Create a SYNTHETIC lab report and sign it with a pathologist document-signing certificate (CR8).
# usage: 11_sign_report.sh <patient-id> "<result text>" [pathologist-NN]    -> reports/<patient-id>.signed.pdf
source "$(dirname "$0")/00_env.sh"
PID="${1:?patient id e.g. P-0001}"; RESULT="${2:?result text}"; WHO="${3:-pathologist-01}"
CN="$WHO.$DOMAIN"; L="$LEAF_DIR/$CN"; [ -f "$L/cert.pem" ] || { echo "no signing certificate for $CN"; exit 1; }
mkdir -p "$LAB/reports"
python3 "$LAB/tools/pdf_tool.py" make "$LAB/reports/$PID.pdf" "$PID" "$RESULT"
python3 "$LAB/tools/pdf_tool.py" sign "$LAB/reports/$PID.pdf" "$LAB/reports/$PID.signed.pdf" \
  "$L/cert.pem" "$L/key.pem" "$ISSUING_DIR/certs/issuing.crt" "$WHO"
log_issuance "REPORT_SIGNED" "patient=$PID signer=$CN sha256=$(sha256sum "$LAB/reports/$PID.signed.pdf" | cut -d' ' -f1)"
echo "Signed report: reports/$PID.signed.pdf"
