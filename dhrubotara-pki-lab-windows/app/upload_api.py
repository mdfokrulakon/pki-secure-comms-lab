#!/usr/bin/env python3
"""Minimal branch upload API (placeholder for the head-office upload service).
Listens on 127.0.0.1 only; nginx terminates mutual TLS and passes the verified
client identity in headers. nginx overwrites these headers, so clients cannot forge them."""
import hashlib, os, re, sqlite3, sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LAB = os.environ["LAB"]
DB = os.path.join(LAB, "run", "uploads.db")
LOG = os.path.join(LAB, "logs", "upload-app.log")
CN_RE = re.compile(r"^branch-([a-z0-9]+)-pc([0-9]+)\.dhrubotara\.test$")

def log(msg):
    with open(LOG, "a") as f:
        f.write(time.strftime("%Y-%m-%dT%H:%M:%S ") + msg + "\n")

def init_db():
    con = sqlite3.connect(DB)
    con.execute("""CREATE TABLE IF NOT EXISTS uploads(
        id INTEGER PRIMARY KEY, ts TEXT, branch TEXT, device TEXT,
        filename TEXT, sha256 TEXT, size INTEGER, client_fp TEXT)""")
    con.commit(); con.close()

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _reply(self, code, text):
        self.send_response(code); self.send_header("Content-Type", "text/plain")
        self.end_headers(); self.wfile.write((text + "\n").encode())
    def do_POST(self):
        verify = self.headers.get("X-Client-Verify", "")
        dn = self.headers.get("X-Client-DN", "")
        fp = self.headers.get("X-Client-FP", "")
        m = re.search(r"CN=([^,]+)", dn)
        cn = m.group(1) if m else ""
        ident = CN_RE.match(cn)
        if verify != "SUCCESS" or not ident:
            log(f"REJECT verify={verify} dn={dn!r} reason=identity-not-a-valid-branch-device")
            return self._reply(403, "rejected")
        n = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(n)
        con = sqlite3.connect(DB)
        con.execute("INSERT INTO uploads(ts,branch,device,filename,sha256,size,client_fp) VALUES(?,?,?,?,?,?,?)",
            (time.strftime("%Y-%m-%dT%H:%M:%S"), ident.group(1), cn,
             self.headers.get("X-Filename", "unnamed"), hashlib.sha256(body).hexdigest(), n, fp))
        con.commit(); con.close()
        log(f"ACCEPT branch={ident.group(1)} device={cn} bytes={n} fp={fp}")
        self._reply(201, f"stored for branch {ident.group(1)}")

if __name__ == "__main__":
    init_db()
    ThreadingHTTPServer(("127.0.0.1", 8081), H).serve_forever()
