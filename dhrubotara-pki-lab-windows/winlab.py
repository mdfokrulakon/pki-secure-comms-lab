#!/usr/bin/env python3
"""Dhrubotara PKI lab - pure Python, runs natively on Windows (no Linux/WSL/nginx/openssl CLI).
  py winlab.py init     create root + issuing CA and the first lab certificates
  py winlab.py          start portal (8443), mTLS upload API (9443), http redirect (8080) and the dashboard (8800)
Lab simplification: one CA passphrase protects both CA keys (real deployment: separate, root offline)."""
import os, re, sys, json, ssl, csv, secrets, time, sqlite3, hashlib, getpass, threading, subprocess, urllib.request, datetime as dt
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID as EKU, ObjectIdentifier
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec
if __name__ == "__main__": sys.modules["winlab"] = sys.modules["__main__"]  # FIX: wintests does `import winlab`; without this Python loads a 2nd copy with empty passphrase/servers
LAB = os.path.dirname(os.path.abspath(__file__)); PKI = f"{LAB}/pki"; D = "dhrubotara.test"
for d in ("pki/leaf", "logs", "reports", "run"): os.makedirs(f"{LAB}/{d}", exist_ok=True)
PW = {"v": os.environ.get("CA_PASS")}; CTX = {}; NOW = lambda: dt.datetime.now(dt.timezone.utc)
SIGN_EKU = ObjectIdentifier("1.3.6.1.5.5.7.3.36")
PROF = {  # profile: (max days, name regex, key usage flags, EKU)
 "server": (90, rf"^[a-z0-9.-]+\.{re.escape(D)}$", dict(digital_signature=1), EKU.SERVER_AUTH),
 "client": (90, rf"^branch-[a-z0-9]+-pc[0-9]+\.{re.escape(D)}$", dict(digital_signature=1), EKU.CLIENT_AUTH),
 "signing": (365, rf"^(pathologist-[0-9]+|organisation-seal)\.{re.escape(D)}$", dict(digital_signature=1, content_commitment=1), SIGN_EKU)}
def KU(**k):
    f = dict(digital_signature=0, content_commitment=0, key_encipherment=0, data_encipherment=0, key_agreement=0, key_cert_sign=0, crl_sign=0, encipher_only=0, decipher_only=0); f.update(k)
    return x509.KeyUsage(**{a: bool(b) for a, b in f.items()})
def pem(o): return o.public_bytes(ser.Encoding.PEM)
def wr(p, b): open(p, "wb").write(b)
def key_pem(k, pw=None): return k.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.BestAvailableEncryption(pw.encode()) if pw else ser.NoEncryption())
def loadkey(p): return ser.load_pem_private_key(open(p, "rb").read(), PW["v"].encode())
def loadcert(p): return x509.load_pem_x509_certificate(open(p, "rb").read())
def nm(cn, ou=None): return x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "BD"), x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Dhrubotara Diagnostics Ltd (Lab)")] + ([x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, ou)] if ou else []) + [x509.NameAttribute(NameOID.COMMON_NAME, cn)])
def log(event, detail):  # hash-chained, tamper-evident issuance log (same format as the Linux kit)
    p = f"{PKI}/issuance.log"; last = open(p).read().splitlines()[-1:] if os.path.exists(p) else []
    prev = hashlib.sha256((last[0] + "\n").encode() if last else b"").hexdigest()
    open(p, "a").write(f"{NOW():%Y-%m-%dT%H:%M:%SZ}|{event}|{detail}|{prev}\n")
def alert(msg): open(f"{LAB}/logs/alerts.log", "a").write(f"[ALERT] {msg}\n"); log("ALERT", msg); return {"rc": 3, "out": f"[ALERT] {msg}"}
def dual(req, app, ch, action):  # CR13: ticket channel + two different people; voice/e-mail/chat never enough
    if ch != "ticket": return alert(f"REFUSED {action}: channel '{ch}' is not the pre-registered ticket channel")
    if not req or not app or req == app: return alert(f"REFUSED {action}: requester and approver must be two different people")
def db(): p = f"{PKI}/db.json"; return json.load(open(p)) if os.path.exists(p) else []
def save(rows): json.dump(rows, open(f"{PKI}/db.json", "w"), indent=1)
def init_ca():
    r = ec.generate_private_key(ec.SECP384R1()); i = ec.generate_private_key(ec.SECP384R1()); t0 = NOW() - dt.timedelta(minutes=5)
    rc = (x509.CertificateBuilder().subject_name(nm("Dhrubotara Lab Root CA")).issuer_name(nm("Dhrubotara Lab Root CA")).public_key(r.public_key()).serial_number(x509.random_serial_number())
      .not_valid_before(t0).not_valid_after(t0 + dt.timedelta(days=3650)).add_extension(x509.BasicConstraints(True, None), True).add_extension(KU(key_cert_sign=1, crl_sign=1), True)
      .add_extension(x509.SubjectKeyIdentifier.from_public_key(r.public_key()), False).sign(r, hashes.SHA384()))
    nc = x509.NameConstraints([x509.DNSName(D)], None)
    ic = (x509.CertificateBuilder().subject_name(nm("Dhrubotara Lab Issuing CA")).issuer_name(rc.subject).public_key(i.public_key()).serial_number(x509.random_serial_number())
      .not_valid_before(t0).not_valid_after(t0 + dt.timedelta(days=1825)).add_extension(x509.BasicConstraints(True, 0), True).add_extension(KU(key_cert_sign=1, crl_sign=1), True)
      .add_extension(nc, True).add_extension(x509.CRLDistributionPoints([x509.DistributionPoint([x509.UniformResourceIdentifier("http://crl.dhrubotara.test/root.crl")], None, None, None)]), False).add_extension(x509.SubjectKeyIdentifier.from_public_key(i.public_key()), False)
      .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(r.public_key()), False).sign(r, hashes.SHA384()))
    for n, o in (("root.crt", rc), ("issuing.crt", ic)): wr(f"{PKI}/{n}", pem(o))
    wr(f"{PKI}/root.key", key_pem(r, PW["v"])); wr(f"{PKI}/issuing.key", key_pem(i, PW["v"])); wr(f"{PKI}/ca-chain.crt", pem(ic) + pem(rc))
    rcrl = x509.CertificateRevocationListBuilder().issuer_name(rc.subject).last_update(t0).next_update(t0 + dt.timedelta(days=365)).add_extension(x509.CRLNumber(1), False).add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(r.public_key()), False).sign(r, hashes.SHA384()); wr(f"{PKI}/root.crl", pem(rcrl))
    save([]); log("ROOT_CREATED", rc.fingerprint(hashes.SHA256()).hex()); publish_crl()
def publish_crl():
    ic = loadcert(f"{PKI}/issuing.crt"); k = loadkey(f"{PKI}/issuing.key"); b = x509.CertificateRevocationListBuilder().issuer_name(ic.subject).last_update(NOW() - dt.timedelta(minutes=1)).next_update(NOW() + dt.timedelta(days=7))
    b = b.add_extension(x509.CRLNumber(int(NOW().timestamp())), False).add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(k.public_key()), False)
    for r in db():
        if r["status"] == "revoked": b = b.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(int(r["serial"], 16)).revocation_date(NOW() - dt.timedelta(seconds=1)).add_extension(x509.CRLReason(x509.ReasonFlags.key_compromise), False).build())
    c = b.sign(k, hashes.SHA256()); wr(f"{PKI}/issuing.crl", pem(c)); wr(f"{PKI}/crl-bundle.pem", pem(c) + open(f"{PKI}/root.crl", "rb").read()); log("CRL_PUBLISHED", f"revoked={sum(r['status']=='revoked' for r in db())}"); reload_tls()
def crl_next_update():
    c = x509.load_pem_x509_crl(open(f"{PKI}/issuing.crl", "rb").read()); return getattr(c, "next_update_utc", None) or c.next_update.replace(tzinfo=dt.timezone.utc)
def crl_guard():  # republish the issuing CRL when fewer than 2 days remain (checked at start and hourly)
    while True:
        try:
            if crl_next_update() - NOW() < dt.timedelta(days=2): publish_crl(); log("CRL_AUTO_RENEWED", "nextUpdate was <2 days away")
        except Exception as e: applog(f"CRL guard error: {e}")
        time.sleep(3600)
def issue(profile, cn, req, app, ch="ticket", days=None, backdate=False):
    if not PW["v"]: return {"rc": 1, "out": "locked: enter the CA passphrase first"}
    bad = dual(req, app, ch, f"issue {profile} {cn}")
    if bad: return bad
    mx, rx, ku, eku = PROF[profile]; days = int(days or mx)
    if not re.match(rx, cn): return alert(f"REFUSED issue {profile}: name '{cn}' is outside certificate policy")
    if days > mx: return alert(f"REFUSED issue {profile} {cn}: validity {days}d exceeds maximum {mx}d")
    ic = loadcert(f"{PKI}/issuing.crt"); ik = loadkey(f"{PKI}/issuing.key"); k = ec.generate_private_key(ec.SECP256R1())  # key made by requester; CA sees public key only
    t0 = NOW() - dt.timedelta(minutes=1); t1 = t0 + dt.timedelta(days=days)
    if backdate: t0, t1 = NOW() - dt.timedelta(days=3), NOW() - dt.timedelta(days=2)
    b = (x509.CertificateBuilder().subject_name(nm(cn, profile)).issuer_name(ic.subject).public_key(k.public_key()).serial_number(x509.random_serial_number()).not_valid_before(t0).not_valid_after(t1)
      .add_extension(x509.BasicConstraints(False, None), True).add_extension(KU(**ku), True).add_extension(x509.ExtendedKeyUsage([eku]), False).add_extension(x509.CRLDistributionPoints([x509.DistributionPoint([x509.UniformResourceIdentifier("http://crl.dhrubotara.test/issuing.crl")], None, None, None)]), False)
      .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ik.public_key()), False))
    if profile == "server": b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), False)
    c = b.sign(ik, hashes.SHA256()); d = f"{PKI}/leaf/{cn}"; os.makedirs(d, exist_ok=True)
    wr(f"{d}/key.pem", key_pem(k)); wr(f"{d}/cert.pem", pem(c)); wr(f"{d}/fullchain.pem", pem(c) + pem(ic)); s = f"{c.serial_number:X}"
    save(db() + [{"serial": s, "cn": cn, "profile": profile, "status": "valid", "expires": t1.strftime("%Y-%m-%d %H:%M")}])
    log("ISSUED", f"profile={profile} cn={cn} serial={s} days={days} requester={req} approver={app} channel={ch}"); return {"rc": 0, "out": f"Issued {profile} certificate for {cn} (serial {s})"}
def revoke(cn, req, app, ch="ticket"):
    bad = dual(req, app, ch, f"revoke {cn}")
    if bad: return bad
    rows = db(); hit = [r for r in rows if r["cn"] == cn and r["status"] == "valid"]
    if not hit: return {"rc": 4, "out": "no valid certificate with that name"}
    for r in hit: r["status"] = "revoked"
    save(rows); log("REVOKED", f"cn={cn} requester={req} approver={app}"); publish_crl(); return {"rc": 0, "out": f"Revoked {cn}; CRL published and loaded by the upload server"}
def ctx(mtls, h=None):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.minimum_version = ssl.TLSVersion.TLSv1_2
    c.set_ciphers("ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305"); c.options |= ssl.OP_NO_TICKET
    h = h or (f"upload.{D}" if mtls else f"portal.{D}"); c.load_cert_chain(f"{PKI}/leaf/{h}/fullchain.pem", f"{PKI}/leaf/{h}/key.pem")
    if mtls: c.verify_mode = ssl.CERT_REQUIRED; c.load_verify_locations(f"{PKI}/ca-chain.crt"); c.load_verify_locations(f"{PKI}/crl-bundle.pem"); c.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
    return c
def reload_tls():
    if "up" in CTX: CTX["up"] = ctx(True)
def applog(m): open(f"{LAB}/logs/upload-app.log", "a").write(f"{NOW():%H:%M:%S} {m}\n")
class TLSServer(ThreadingHTTPServer):
    def __init__(s, a, h, key): super().__init__(a, h); s.key = key
    def get_request(s): sock, addr = super().get_request(); return CTX[s.key].wrap_socket(sock, server_side=True, do_handshake_on_connect=False), addr
    def handle_error(s, *a): pass
class Base(BaseHTTPRequestHandler):
    def log_message(s, *a): pass
    def setup(s):
        try: s.request.do_handshake()
        except Exception as e: applog(f"REJECT handshake: {str(e)[:90]}"); raise
        super().setup()
class Portal(Base):
    def do_GET(s):
        b = b"<h1>Dhrubotara Patient Portal (lab replica)</h1><p>Synthetic data only.</p>"; s.send_response(200); s.send_header("Strict-Transport-Security", "max-age=31536000")
        s.send_header("Content-Length", str(len(b))); s.end_headers(); s.wfile.write(b)
class Upload(Base):
    def do_POST(s):
        subj = dict(x[0] for x in s.request.getpeercert().get("subject", ())); cn = subj.get("commonName", ""); m = re.match(rf"^branch-([a-z0-9]+)-pc([0-9]+)\.{re.escape(D)}$", cn)
        if not m: applog(f"REJECT identity {cn!r}"); s.send_response(403); s.end_headers(); return
        body = s.rfile.read(min(int(s.headers.get("Content-Length", 0)), 5_000_000)); con = sqlite3.connect(f"{LAB}/run/uploads.db")
        con.execute("CREATE TABLE IF NOT EXISTS u(ts,branch,device,sha256,size)"); con.execute("INSERT INTO u VALUES(?,?,?,?,?)", (str(NOW()), m.group(1), cn, hashlib.sha256(body).hexdigest(), len(body))); con.commit(); con.close()
        applog(f"ACCEPT branch={m.group(1)} device={cn} bytes={len(body)}"); s.send_response(201); s.end_headers(); s.wfile.write(b"stored")
class Redir(BaseHTTPRequestHandler):
    def log_message(s, *a): pass
    def do_GET(s): s.send_response(301); s.send_header("Location", f"https://portal.{D}:8443/"); s.end_headers()
def start():
    if "p" in CTX: return {"rc": 0, "out": "already running"}
    CTX["p"] = ctx(False); CTX["up"] = ctx(True)
    for a, h, k in (((("127.0.0.1", 8443)), Portal, "p"), (("127.0.0.1", 9443), Upload, "up")): threading.Thread(target=TLSServer(a, h, k).serve_forever, daemon=True).start()
    threading.Thread(target=ThreadingHTTPServer(("127.0.0.1", 8080), Redir).serve_forever, daemon=True).start(); return {"rc": 0, "out": "Portal :8443 (TLS), upload API :9443 (mutual TLS + CRL), redirect :8080 running on 127.0.0.1"}
def upload(cn):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); c.load_verify_locations(f"{PKI}/ca-chain.crt"); c.check_hostname = False
    try:
        c.load_cert_chain(f"{PKI}/leaf/{cn}/fullchain.pem", f"{PKI}/leaf/{cn}/key.pem")
        r = urllib.request.urlopen(urllib.request.Request("https://127.0.0.1:9443/upload", b"synthetic upload", method="POST"), context=c, timeout=5); code = r.status
    except urllib.error.HTTPError as e: code = e.code
    except Exception as e: return {"rc": 1, "out": f"REFUSED at TLS handshake (nothing stored): {str(e)[:120]}"}
    return {"rc": 0 if code == 201 else 1, "out": f"HTTP {code}: " + ("stored" if code == 201 else "refused")}
def tool(*a): p = subprocess.run([sys.executable, f"{LAB}/tools/pdf_tool.py", *a], capture_output=True, text=True); return {"rc": p.returncode, "out": (p.stdout + p.stderr)[-2500:]}
def expiry():
    out, rc = [], 0
    for lab, f in (("root CA", "root.crt"), ("issuing CA", "issuing.crt")):
        left = (loadcert(f"{PKI}/{f}").not_valid_after_utc - NOW()).days
        t = "EXPIRED" if left < 0 else "WARNING (<30 days)" if left < 30 else "OK"; rc = rc or (t != "OK"); out.append(f"{t:20} {lab} ({left} days left)")
    try:
        left = (crl_next_update() - NOW()).days; t = "EXPIRED" if left < 0 else "WARNING (<2 days)" if left < 2 else "OK"; rc = rc or (t != "OK"); out.append(f"{t:20} issuing CRL ({left} days to nextUpdate)")
    except Exception as e: out.append(f"WARNING              issuing CRL unreadable: {e}"); rc = 1
    for r in db():
        left = (dt.datetime.strptime(r["expires"], "%Y-%m-%d %H:%M") - dt.datetime.utcnow()).days
        t = "EXPIRED" if left < 0 else "WARNING (<30 days)" if left < 30 else "OK"; rc = rc or (t != "OK"); out.append(f"{t:20} {r['cn']} ({left} days left)")
    return {"rc": int(rc), "out": "\n".join(out)}
def tail(p, n=40):
    try: return "".join(open(p).readlines()[-n:])
    except OSError: return "(empty)"
RX = {"patient": r"^[A-Za-z0-9-]{1,24}$", "cn": r"^[a-z0-9.-]{1,100}$", "signer": r"^(pathologist-[0-9]+|organisation-seal)$", "result": r"^[A-Za-z0-9 .:-]{1,40}$", "requester": r"^[a-z0-9-]{0,40}$", "approver": r"^[a-z0-9-]{0,40}$",
      "channel": r"^(ticket|voice|email|chat)$", "profile": r"^(server|client|signing)$", "kind": r"^(signed|tampered)$"}
def api(path, d):
    for k, v in d.items():  # reject anything unexpected (path traversal, injection) before it reaches files or subprocesses
        if k not in RX or not re.match(RX[k], str(v)): raise ValueError(f"invalid input: {k}")
    g = lambda k, dv="": str(d.get(k, dv))
    if path == "status":
        rows = db(); now = dt.datetime.utcnow()
        for r in rows:
            if r["status"] == "valid" and dt.datetime.strptime(r["expires"], "%Y-%m-%d %H:%M") < now: r["status"] = "expired"
        return {"ca": os.path.exists(f"{PKI}/issuing.crt"), "unlocked": bool(PW["v"]), "nginx": "p" in CTX, "api": "up" in CTX, "certs": [{"status": r["status"], "expires": r["expires"], "serial": r["serial"], "cn": r["cn"]} for r in rows]}
    if path == "unlock": return {"rc": 0, "out": "The CA passphrase is entered in the terminal at start-up (never through the browser)."}
    if path == "start": return start()
    if path == "issue": return issue(g("profile"), g("cn"), g("requester"), g("approver"), g("channel", "ticket"))
    if path == "revoke": return revoke(g("cn"), g("requester"), g("approver"), g("channel", "ticket"))
    if path == "upload": return upload(g("cn"))
    if path == "sign":
        s = f"{PKI}/leaf/{g('signer','pathologist-01')}.{D}"; r = f"{LAB}/reports/{g('patient')}"
        a = tool("make", r + ".pdf", g("patient"), g("result")); return a if a["rc"] else tool("sign", r + ".pdf", r + ".signed.pdf", s + "/cert.pem", s + "/key.pem", f"{PKI}/issuing.crt", g("signer", "pathologist-01"))
    if path == "verify": return tool("verify", f"{LAB}/reports/{g('patient')}.{g('kind','signed')}.pdf", f"{PKI}/root.crt", f"{PKI}/issuing.crt", f"{PKI}/crl-bundle.pem")
    if path == "tamper":
        s = f"{LAB}/reports/{g('patient')}.signed.pdf"; r = g("result").encode(); wr(s.replace(".signed", ".tampered"), open(s, "rb").read().replace(r, b"X" * len(r))); return {"rc": 0, "out": "Created tampered copy."}
    if path == "monitor": return expiry()
    if path == "tests": import wintests; return wintests.run()
    if path == "logs": return {"issuance": tail(f"{PKI}/issuance.log"), "alerts": tail(f"{LAB}/logs/alerts.log"), "upload": tail(f"{LAB}/logs/upload-app.log")}
    if path == "results":
        try: return {"rows": list(csv.DictReader(open(f"{LAB}/evidence/test-results.csv")))}
        except OSError: return {"rows": []}
    return {"error": "unknown"}
TOKEN = secrets.token_urlsafe(12); SESS = set(); FAILS = []
LOGIN = b"<!doctype html><meta charset=utf-8><title>Lab login</title><body style='font:16px system-ui;max-width:360px;margin:15vh auto'><h2>Dhrubotara PKI Lab Console</h2><p>Enter the access code shown in the terminal window.</p><form method=post action=/login><input name=code type=password autofocus style='width:100%;padding:8px'><button style='margin-top:10px;padding:8px 16px'>Sign in</button></form></body>"
HDR = {"Strict-Transport-Security": "max-age=31536000", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store",
       "Content-Security-Policy": "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"}
class Dash(Base):  # HTTPS dashboard: TLS (handshake in Base.setup), login, session cookie, CSRF header, host check, security headers
    def out(s, code, body, ct="text/html; charset=utf-8", extra=()):
        s.send_response(code); s.send_header("Content-Type", ct); s.send_header("Content-Length", str(len(body)))
        for k, v in list(HDR.items()) + list(extra): s.send_header(k, v)
        s.end_headers(); s.wfile.write(body)
    def authed(s): m = re.search(r"lab=([\w-]+)", s.headers.get("Cookie", "")); return bool(m and m.group(1) in SESS)
    def host_ok(s): return s.headers.get("Host", "") == f"console.{D}:8800"
    def do_GET(s):
        if not s.host_ok(): return s.out(400, b"bad host")
        if s.path.startswith("/api/"):
            return s.out(200, json.dumps(api(s.path[5:], {})).encode(), "application/json") if s.authed() else s.out(401, b'{"error":"login required"}', "application/json")
        s.out(200, open(f"{LAB}/dashboard/index.html", "rb").read()) if s.authed() else s.out(200, LOGIN)
    def do_POST(s):
        if not s.host_ok(): return s.out(400, b"bad host")
        body = s.rfile.read(min(int(s.headers.get("Content-Length", 0)), 20000))
        if s.path == "/login":
            now = time.time(); FAILS[:] = [t for t in FAILS if now - t < 60]
            if len(FAILS) >= 5: return s.out(429, b"Too many attempts. Wait one minute.")
            code = __import__("urllib.parse").parse.unquote_plus(re.sub(r"^code=", "", body.decode(errors="ignore")))
            if secrets.compare_digest(code, TOKEN):
                sid = secrets.token_urlsafe(24); SESS.add(sid); return s.out(303, b"", extra=[("Location", "/"), ("Set-Cookie", f"lab={sid}; HttpOnly; Secure; SameSite=Strict; Path=/")])
            FAILS.append(now); return s.out(401, LOGIN)
        if not s.authed(): return s.out(401, b'{"error":"login required"}', "application/json")
        if s.headers.get("X-Lab") != "1": return s.out(403, b'{"error":"missing CSRF header"}', "application/json")
        try: r = api(s.path[5:], json.loads(body or b"{}"))
        except Exception as e: r = {"rc": 1, "out": f"{type(e).__name__}: {e}"}
        s.out(200, json.dumps(r).encode(), "application/json")
def spki_pin():  # base64(SHA-256(SubjectPublicKeyInfo)) of the lab root: lets ONE throwaway browser profile trust ONLY this root
    import base64
    return base64.b64encode(hashlib.sha256(loadcert(f"{PKI}/root.crt").public_key().public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)).digest()).decode()
def browser():  # isolated lab browser: separate temp profile, no extensions, root pinned only here (never in Windows or your everyday browser)
    import tempfile
    exe = next((p for p in (r"C:\Program Files\Google\Chrome\Application\chrome.exe", r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe", r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", r"C:\Program Files\Microsoft\Edge\Application\msedge.exe") if os.path.exists(p)), None)
    if not exe: sys.exit("Chrome/Edge not found. Use the Firefox lab-profile method in SETUP_WINDOWS_NATIVE.md")
    prof = os.path.join(tempfile.gettempdir(), "dhrubotara-lab-browser-profile")
    subprocess.Popen([exe, f"--user-data-dir={prof}", f"--ignore-certificate-errors-spki-list={spki_pin()}", "--no-first-run", "--disable-extensions", "--disable-sync", f"https://console.{D}:8800"])
    print("Lab browser opened in a separate throwaway profile (root pinned only there). Close it when finished; it is deleted by end-of-semester cleanup.")
def destroy():  # semester-end rule: destroy lab CA keys, remove lab root trust, delete the lab browser profile
    import shutil, tempfile
    if input("Type DESTROY to permanently delete ALL lab keys and certificates: ") != "DESTROY": sys.exit("Cancelled.")
    for r, _, fs in os.walk(PKI):
        for f in fs:
            if f.endswith((".key", "key.pem")):
                p = os.path.join(r, f); n = os.path.getsize(p)
                with open(p, "r+b") as fh: fh.write(os.urandom(n)); fh.flush(); os.fsync(fh.fileno())  # overwrite before delete
    for d in (PKI, f"{LAB}/run"): shutil.rmtree(d, ignore_errors=True)
    shutil.rmtree(os.path.join(tempfile.gettempdir(), "dhrubotara-lab-browser-profile"), ignore_errors=True)
    print("Done: CA/server/client/signing keys overwritten and deleted, lab browser profile removed.\nNOW ALSO: (1) delete the 'lab' Firefox profile if you made one, (2) remove the dhrubotara.test line from C:\\Windows\\System32\\drivers\\etc\\hosts, (3) write 'lab CA keys destroyed on <date>' in your report.")
if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "browser": browser(); sys.exit()
    if len(sys.argv) > 1 and sys.argv[1] == "destroy": destroy(); sys.exit()
    new = not os.path.exists(f"{PKI}/issuing.crt")
    if new:
        PW["v"] = getpass.getpass("First run. Choose a CA passphrase (write it down): "); init_ca()
        for p, cn in (("server", f"portal.{D}"), ("server", f"upload.{D}"), ("client", f"branch-mirpur-pc01.{D}"), ("client", f"branch-uttara-pc01.{D}"), ("signing", f"pathologist-01.{D}")): print(issue(p, cn, "it-officer-1", "it-officer-2")["out"])
    else:
        PW["v"] = getpass.getpass("CA passphrase: ")
        try: loadkey(f"{PKI}/issuing.key")
        except Exception: sys.exit("Wrong passphrase.")
    if not os.path.exists(f"{PKI}/leaf/console.{D}/cert.pem"): print(issue("server", f"console.{D}", "it-officer-1", "it-officer-2")["out"])
    threading.Thread(target=crl_guard, daemon=True).start()
    CTX["c"] = ctx(False, f"console.{D}"); fp = loadcert(f"{PKI}/root.crt").fingerprint(hashes.SHA256()).hex(":").upper()
    print(f"\nLab root CA SHA-256 fingerprint (compare it in the browser before trusting): {fp}")
    print(f"ACCESS CODE (this run only): {TOKEN}\nOpen: https://console.{D}:8800   (needs the hosts entry; see SETUP_WINDOWS_NATIVE.md)   Ctrl+C to stop")
    TLSServer(("127.0.0.1", 8800), Dash, "c").serve_forever()
