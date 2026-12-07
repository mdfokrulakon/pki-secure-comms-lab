#!/usr/bin/env bash
# Show that traffic is encrypted (protocol analyser evidence). Needs tcpdump (and root for capture on lo):
#   sudo ./scripts/18_capture_demo.sh        -> evidence/traffic.pcap, checks the plaintext marker is NOT visible
# For the demo you can open evidence/traffic.pcap in Wireshark (Follow TLS stream shows only encrypted records).
source "$(dirname "$0")/00_env.sh"; set +e +o pipefail
command -v tcpdump >/dev/null || { echo "tcpdump missing (sudo apt install tcpdump) - or use Wireshark on interface 'lo'"; exit 77; }
MARK="SYNTHETIC-PATIENT-MARKER-$$"; PCAP="$EVID/traffic.pcap"
timeout 8 tcpdump -i lo -w "$PCAP" "tcp port $PORTAL_PORT or tcp port $UPLOAD_PORT or tcp port $HTTP_PORT" >/dev/null 2>&1 &
TP=$!; sleep 1
L="$LEAF_DIR/branch-mirpur-pc01.$DOMAIN"
echo "$MARK name=Test Patient result=REACTIVE" | curl -s -o /dev/null --cacert "$CHAIN" --cert "$L/cert.pem" --key "$L/key.pem" \
  --resolve "$UPLOAD_HOST:$UPLOAD_PORT:127.0.0.1" -H 'X-Filename: cap.txt' --data-binary @- "https://$UPLOAD_HOST:$UPLOAD_PORT/upload"
echo "$MARK plain-http-probe" | curl -s -o /dev/null --resolve "$PORTAL_HOST:$HTTP_PORT:127.0.0.1" --data-binary @- "http://$PORTAL_HOST:$HTTP_PORT/" 
sleep 2; kill $TP 2>/dev/null; wait $TP 2>/dev/null
n=$(tcpdump -nr "$PCAP" 2>/dev/null | wc -l); hits=$(strings "$PCAP" | grep -c "$MARK")
echo "packets captured: $n ; plaintext marker occurrences in capture: $hits"
echo "(the single plain-HTTP probe on :$HTTP_PORT is expected to show 1 hit - it is the redirect-only port, and proves what UNencrypted looks like)"
[ "$n" -gt 0 ] && [ "$hits" -le 1 ]
