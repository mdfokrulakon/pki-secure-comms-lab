#!/usr/bin/env python3
"""Local web dashboard for the Dhrubotara PKI lab. Binds to 127.0.0.1:8800 only. Runs the lab scripts.
The ISSUING passphrase is kept in this process's memory only (never written to disk)."""
import json, os, subprocess, csv, re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENV = dict(os.environ, LAB=LAB)
def sh(args, t=240):
    p = subprocess.run(args, cwd=LAB, env=ENV, capture_output=True, text=True, timeout=t)
    return {"rc": p.returncode, "out": (p.stdout + p.stderr)[-3500:]}
def S(n): return os.path.join(LAB, "scripts", n)
def certs():
    rows = []
    try:
        for l in open(f"{LAB}/pki/issuing/index.txt"):
            f = l.rstrip("\n").split("\t")
            if len(f) >= 6:
                cn = re.search(r"CN=([^/]+)", f[5]); rows.append({"status": {"V":"valid","R":"revoked","E":"expired"}.get(f[0], f[0]),
                    "expires": f[1], "serial": f[3], "cn": cn.group(1) if cn else f[5]})
    except FileNotFoundError: pass
    return rows
def tail(p, n=40):
    try: return "".join(open(p).readlines()[-n:])
    except FileNotFoundError: return "(empty)"
def api(path, d):
    a = lambda k, dv="": str(d.get(k, dv))
    if path == "status":
        up = lambda f: os.path.exists(f"{LAB}/run/{f}") and subprocess.run(["kill","-0",open(f"{LAB}/run/{f}").read().strip()],capture_output=True).returncode==0
        return {"ca": os.path.exists(f"{LAB}/pki/issuing/certs/issuing.crt"), "unlocked": "ISSUING_PASS" in ENV,
                "nginx": up("nginx.pid"), "api": up("api.pid"), "certs": certs()}
    if path == "unlock": ENV["ISSUING_PASS"] = a("pass"); return {"ok": True}
    if path == "start": return sh([S("05_start.sh")])
    if path == "issue": return sh([S("03_issue.sh"), a("profile"), a("cn"), "--requester", a("requester"), "--approver", a("approver"), "--channel", a("channel","ticket")])
    if path == "revoke": return sh([S("07_revoke.sh"), a("cn"), "--requester", a("requester"), "--approver", a("approver"), "--channel", a("channel","ticket")])
    if path == "upload":
        L = f"{LAB}/pki/leaf/{a('cn')}"
        r = sh(["bash","-c",f"echo 'synthetic upload' | curl -s -o /dev/null -w '%{{http_code}}' --cacert pki/ca-chain.crt --cert {L}/cert.pem --key {L}/key.pem --resolve upload.dhrubotara.test:9443:127.0.0.1 -H 'X-Filename: ui.txt' --data-binary @- https://upload.dhrubotara.test:9443/upload"])
        code = r["out"].strip()[-3:]; return {"rc": 0 if code == "201" else 1, "out": f"HTTP {code}: " + ("stored" if code == "201" else "REFUSED (nothing stored)")}
    if path == "sign": return sh([S("11_sign_report.sh"), a("patient","P-2001"), a("result","REACTIVE"), a("signer","pathologist-01")])
    if path == "verify": return sh([S("12_verify_report.sh"), f"reports/{a('patient')}.{a('kind','signed')}.pdf"])
    if path == "tamper":
        s = f"{LAB}/reports/{a('patient')}.signed.pdf"; b = open(s,"rb").read(); r = a("result","REACTIVE").encode()
        open(s.replace(".signed",".tampered"),"wb").write(b.replace(r, b"X"*len(r))); return {"rc":0,"out":"Created tampered copy (one field overwritten)."}
    if path == "monitor": return sh([S("10_expiry_monitor.sh")])
    if path == "tests": return sh([S("09_run_tests.sh")], 600)
    if path == "logs": return {"issuance": tail(f"{LAB}/pki/issuance.log"), "alerts": tail(f"{LAB}/logs/alerts.log"), "upload": tail(f"{LAB}/logs/upload-app.log"), "nginx": tail(f"{LAB}/logs/nginx-error.log")}
    if path == "results":
        try: return {"rows": list(csv.DictReader(open(f"{LAB}/evidence/test-results.csv")))}
        except FileNotFoundError: return {"rows": []}
    return {"error": "unknown"}
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, code, body, ct):
        self.send_response(code); self.send_header("Content-Type", ct); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        if self.path.startswith("/api/"): return self._send(200, json.dumps(api(self.path[5:], {})).encode(), "application/json")
        self._send(200, open(os.path.join(LAB, "dashboard", "index.html"), "rb").read(), "text/html; charset=utf-8")
    def do_POST(self):
        d = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        try: r = api(self.path[5:], d)
        except Exception as e: r = {"rc": 1, "out": str(e)}
        self._send(200, json.dumps(r).encode(), "application/json")
if __name__ == "__main__":
    print("Dashboard: http://localhost:8800  (Ctrl+C to stop)")
    ThreadingHTTPServer(("127.0.0.1", 8800), H).serve_forever()
