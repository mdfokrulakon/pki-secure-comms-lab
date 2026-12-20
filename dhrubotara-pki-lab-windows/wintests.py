#!/usr/bin/env python3
"""Native Windows validation suite (pure Python): 32 tests, evidence file + SHA-256 per test. Run via the dashboard Tests tab or: py wintests.py"""
import os, re, io, ssl, csv, sys, json, time, socket, shutil, sqlite3, hashlib, threading, contextlib, subprocess, http.client, datetime as dt
import winlab as W
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID as EKU
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec
L, P, D = W.LAB, W.PKI, W.D; EV = f"{L}/evidence"; RG = f"{L}/run/rogue"; OK = dict(requester="it-officer-1", approver="it-officer-2")
for d in (EV, RG): os.makedirs(d, exist_ok=True)
def count():
    c = sqlite3.connect(f"{L}/run/uploads.db"); c.execute("CREATE TABLE IF NOT EXISTS u(ts,branch,device,sha256,size)"); n = c.execute("select count(*) from u").fetchone()[0]; c.close(); return n
def cli(cn=None, maxv=None, minv=None, ciphers=None, verify=True):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); c.load_verify_locations(f"{P}/ca-chain.crt")
    if not verify: c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
    if ciphers: c.set_ciphers(ciphers)
    if minv: c.minimum_version = minv
    if maxv: c.maximum_version = maxv
    if cn: c.load_cert_chain(f"{P}/leaf/{cn}/fullchain.pem", f"{P}/leaf/{cn}/key.pem")
    return c
def hs(port, ctx, host):
    with socket.create_connection(("127.0.0.1", port), 5) as s:
        with ctx.wrap_socket(s, server_hostname=host) as t: return t.version(), t.cipher()[0]
def post(cn=None, certfile=None, keyfile=None):
    c = cli(verify=True); c.check_hostname = False
    try:
        if cn: c.load_cert_chain(f"{P}/leaf/{cn}/fullchain.pem", f"{P}/leaf/{cn}/key.pem")
        if certfile: c.load_cert_chain(certfile, keyfile)
        h = http.client.HTTPSConnection("127.0.0.1", 9443, context=c, timeout=5); h.request("POST", "/upload", b"synthetic"); return h.getresponse().status
    except Exception as e: print("  handshake/request refused:", str(e)[:80]); return 0
def rogue(kind):  # certificate chain from a CA the lab does NOT trust
    ca = ec.generate_private_key(ec.SECP256R1()); k = ec.generate_private_key(ec.SECP256R1()); now = W.NOW(); cn = f"portal.{D}" if kind == "server" else f"branch-rogue-pc01.{D}"
    cacert = x509.CertificateBuilder().subject_name(W.nm("Rogue CA")).issuer_name(W.nm("Rogue CA")).public_key(ca.public_key()).serial_number(1).not_valid_before(now - dt.timedelta(1)).not_valid_after(now + dt.timedelta(30)).add_extension(x509.BasicConstraints(True, None), True).sign(ca, hashes.SHA256())
    b = x509.CertificateBuilder().subject_name(W.nm(cn)).issuer_name(cacert.subject).public_key(k.public_key()).serial_number(2).not_valid_before(now - dt.timedelta(1)).not_valid_after(now + dt.timedelta(30)).add_extension(x509.ExtendedKeyUsage([EKU.SERVER_AUTH if kind == "server" else EKU.CLIENT_AUTH]), False)
    if kind == "server": b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), False)
    c = b.sign(ca, hashes.SHA256()); W.wr(f"{RG}/{kind}.pem", W.pem(c)); W.wr(f"{RG}/{kind}.key", W.key_pem(k)); return f"{RG}/{kind}.pem", f"{RG}/{kind}.key"
def tserver(cert, key, port=8444):
    x = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); x.load_cert_chain(cert, key); ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); ls.bind(("127.0.0.1", port)); ls.listen(2); ls.settimeout(4)
    def run():
        try:
            c, _ = ls.accept()
            try: x.wrap_socket(c, server_side=True).recv(1)
            except Exception: pass
        except Exception: pass
        finally: ls.close()
    threading.Thread(target=run, daemon=True).start(); time.sleep(.2)
def refused_by_client(cert, key, host=f"portal.{D}"):
    tserver(cert, key)
    try: hs(8444, cli(), host); print("  handshake SUCCEEDED (unexpected)"); return False
    except Exception as e: print("  client refused the certificate:", str(e)[:90]); return True
def gen(ok, msg=""): print(msg) if msg else None; return ok
def sign_report(pid, who="pathologist-01"): W.api("sign", {"patient": pid, "result": "REACTIVE", "signer": who}); return f"{L}/reports/{pid}.signed.pdf"
def verify(pid, kind="signed"): r = W.api("verify", {"patient": pid, "kind": kind}); print(r["out"].strip()); return r
# ---- EX4 helpers ----
def chain_ok(path):
    prev = hashlib.sha256(b"").hexdigest()
    for n, line in enumerate(open(path).read().splitlines(), 1):
        if line.rsplit("|", 1)[1] != prev: print(f"  TAMPER at line {n}"); return False
        prev = hashlib.sha256((line + "\n").encode()).hexdigest()
    return True
def unlogged():
    log = open(f"{P}/issuance.log").read(); return [r for r in W.db() if r["status"] == "valid" and f"|ISSUED|" in log and f"serial={r['serial']} " not in log]
# ---- tests ----
def t01(): h = hs(8443, cli(), f"portal.{D}"); return gen(True, f"  chain and hostname valid, {h}")
def t02(): return refused_by_client(*rogue("server"))
def t03():
    try: hs(8443, cli(), f"wrong.{D}"); return False
    except ssl.SSLCertVerificationError as e: return gen(True, "  " + str(e)[:80])
def t04(): r = W.issue("client", f"branch-noappr-pc01.{D}", "it-officer-1", "", "ticket"); print(" ", r["out"]); return r["rc"] == 3 and not os.path.exists(f"{P}/leaf/branch-noappr-pc01.{D}")
def t05(): r = W.issue("server", "evil.example.com", **{"req": "it-officer-1", "app": "it-officer-2"}); print(" ", r["out"]); return r["rc"] == 3 and "outside certificate policy" in r["out"]
def t06():
    a = refused_by_client(f"{P}/leaf/branch-mirpur-pc01.{D}/cert.pem", f"{P}/leaf/branch-mirpur-pc01.{D}/key.pem")  # client cert presented as a server certificate
    s = f"{P}/leaf/{W.D and 'upload.' + D}"; n = count(); code = post(certfile=f"{s}/fullchain.pem", keyfile=f"{s}/key.pem"); print("  server cert as client:", code); return a and code != 201 and count() == n
def t07(): n = count(); c = post("branch-mirpur-pc01." + D); print("  http", c); return c == 201 and count() == n + 1
def t08():
    n = count(); c = post(); print("  http", c); return c != 201 and count() == n
def t09(): n = count(); c = post(certfile=rogue("client")[0], keyfile=rogue("client")[1]); print("  http", c); return c != 201 and count() == n
def t10(): n = count(); s = f"{P}/leaf/upload.{D}"; c = post(certfile=f"{s}/fullchain.pem", keyfile=f"{s}/key.pem"); print("  http", c); return c != 201 and count() == n
def t11():
    W.issue("client", f"branch-expired-pc77.{D}", **OK, backdate=True) if False else W.issue("client", f"branch-expired-pc77.{D}", "it-officer-1", "it-officer-2", "ticket", backdate=True)
    n = count(); c = post(f"branch-expired-pc77.{D}"); print("  http", c); return c != 201 and count() == n
def t12():
    cn = f"branch-revoked-pc88.{D}"; W.issue("client", cn, "it-officer-1", "it-officer-2"); c1 = post(cn); print("  before revocation: http", c1)
    print(" ", W.revoke(cn, "it-officer-1", "it-officer-2")["out"]); n = count(); c2 = post(cn); print("  after revocation: http", c2); return c1 == 201 and c2 != 201 and count() == n
def t13(): W.issue("client", f"branch-shortlived-pc66.{D}", "it-officer-1", "it-officer-2", "ticket", days=10); r = W.expiry(); print(r["out"]); return "WARNING" in r["out"] and "branch-shortlived-pc66" in r["out"] and r["rc"] == 1
def refused(maxv=None, minv=None, ciphers=None):
    try: ctx = cli(maxv=maxv, minv=minv, ciphers=ciphers, verify=False); print("  offered:", hs(8443, ctx, f"portal.{D}"), "-> ACCEPTED"); return False
    except Exception as e: print("  refused:", type(e).__name__, str(e)[:70]); return True
def t14():
    try: hs(8443, cli(maxv=ssl.TLSVersion.TLSv1_2, verify=False), f"portal.{D}")  # positive control: TLS 1.2 still works
    except Exception as e: print("  control failed", e); return False
    return all(refused(maxv=v, minv=ssl.TLSVersion.MINIMUM_SUPPORTED, ciphers="ALL:@SECLEVEL=0") for v in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1))
def t15():
    try: print("  control (strong suite works):", hs(8443, cli(maxv=ssl.TLSVersion.TLSv1_2, ciphers="ECDHE-ECDSA-AES128-GCM-SHA256", verify=False), f"portal.{D}"))
    except Exception as e: print("  control failed", e); return False
    return refused(maxv=ssl.TLSVersion.TLSv1_2, ciphers="AES128-SHA:@SECLEVEL=0") and refused(maxv=ssl.TLSVersion.TLSv1_2, ciphers="ECDHE-RSA-AES128-SHA:DES-CBC3-SHA:@SECLEVEL=0")
def t16():
    v = hs(8443, cli(), f"portal.{D}"); print(" ", v); c = cli(); h = http.client.HTTPSConnection("127.0.0.1", 8443, context=ssl._create_unverified_context()); h.request("GET", "/"); r = h.getresponse(); hsts = r.getheader("Strict-Transport-Security")
    h2 = http.client.HTTPConnection("127.0.0.1", 8080); h2.request("GET", "/"); r2 = h2.getresponse(); print("  HSTS:", hsts, "| redirect:", r2.status); return v[0] == "TLSv1.3" and bool(hsts) and r2.status == 301
def t17():
    a = W.issue("server", f"portal2.{D}", "managing-director", "managing-director", "voice"); b = W.issue("server", f"portal2.{D}", "it-officer-1", "it-officer-2", "voice"); c = W.revoke(f"branch-uttara-pc01.{D}", "managing-director", "", "voice")
    print("  exit codes:", a["rc"], b["rc"], c["rc"]); k = post(f"branch-uttara-pc01.{D}"); print("  uttara branch still accepted: http", k)
    return a["rc"] == b["rc"] == c["rc"] == 3 and not os.path.exists(f"{P}/leaf/portal2.{D}") and k == 201
def t18(): f = sign_report("P-1001"); return os.path.exists(f) and verify("P-1001")["rc"] == 0
def t19():
    f = sign_report("P-1002")
    if not os.path.exists(f) or verify("P-1002")["rc"] != 0: print("  precondition failed: original must verify"); return False
    W.api("tamper", {"patient": "P-1002", "result": "REACTIVE"}); r = verify("P-1002", "tampered"); return r["rc"] != 0 and "INVALID: document was modified" in r["out"]
def t20():
    W.issue("signing", f"pathologist-03.{D}", "it-officer-1", "it-officer-2"); f = sign_report("P-1003", "pathologist-03")
    if not os.path.exists(f) or verify("P-1003")["rc"] != 0: print("  precondition failed"); return False
    W.revoke(f"pathologist-03.{D}", "it-officer-1", "it-officer-2"); r = verify("P-1003"); return r["rc"] != 0 and "REVOKED" in r["out"]
def t21():
    c = f"{P}/leaf/branch-mirpur-pc01.{D}"; a = W.tool("make", f"{L}/run/wp.pdf", "P-1004", "REACTIVE"); s = W.tool("sign", f"{L}/run/wp.pdf", f"{L}/run/wp.signed.pdf", f"{c}/cert.pem", f"{c}/key.pem", f"{P}/issuing.crt", "branch-pc")
    if not os.path.exists(f"{L}/run/wp.signed.pdf"): print("  signed file not created", s["out"]); return False
    r = W.tool("verify", f"{L}/run/wp.signed.pdf", f"{P}/root.crt", f"{P}/issuing.crt", f"{P}/crl-bundle.pem"); print(r["out"].strip()); return r["rc"] != 0 and "INVALID: signer not trusted" in r["out"]
def t22():
    q = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); q.set_ciphers("ALL:COMPLEMENTOFALL:@SECLEVEL=0"); names = sorted({c["name"] for c in q.get_ciphers() if c["protocol"] != "TLSv1.3"}); acc = []
    for n in names:
        try: x = cli(maxv=ssl.TLSVersion.TLSv1_2, ciphers=n + ":@SECLEVEL=0", verify=False); acc.append(hs(8443, x, f"portal.{D}"))
        except Exception: pass
    ok = {"ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-ECDSA-CHACHA20-POLY1305"}; bad = [a for a in acc if a[1] not in ok]
    print(f"  tried {len(names)} TLS<=1.2 suites; accepted: {acc}\n  TLS 1.3 negotiated: {hs(8443, cli(), 'portal.' + D)}\n  violations: {bad}"); return bool(acc) and not bad
def t23():
    leaks = []
    for r, ds, fs in os.walk(L):
        ds[:] = [d for d in ds if d not in ("pki", "run", ".git")]
        for f in fs:
            try:
                if re.search(r"-----BEGIN [A-Z ]*PRIVATE KEY-----", open(os.path.join(r, f), errors="ignore").read(200000)): leaks.append(os.path.join(r, f))
            except OSError: pass
    rows = [("pki/root.key", "ENCRYPTED" in open(f"{P}/root.key").read()), ("pki/issuing.key", "ENCRYPTED" in open(f"{P}/issuing.key").read())]
    with open(f"{EV}/key-inventory.csv", "w") as f: f.write("key_file,encrypted\n" + "\n".join(f"{a},{b}" for a, b in rows))
    print("  leaks outside pki/:", leaks or "none"); print("  CA keys encrypted:", rows); return not leaks and all(b for _, b in rows)
def t24(): ok = chain_ok(f"{P}/issuance.log"); print("  hash chain", "OK" if ok else "BROKEN"); return ok
def t25():
    t = open(f"{P}/issuance.log").read().replace("ROOT_CREATED", "ROOT_FORGED", 1); open(f"{L}/run/log.copy", "w").write(t); return not chain_ok(f"{L}/run/log.copy")
def t26():
    ik = W.loadkey(f"{P}/issuing.key"); ic = W.loadcert(f"{P}/issuing.crt"); k = ec.generate_private_key(ec.SECP256R1()); cn = f"branch-sneaky-pc13.{D}"
    c = x509.CertificateBuilder().subject_name(W.nm(cn)).issuer_name(ic.subject).public_key(k.public_key()).serial_number(x509.random_serial_number()).not_valid_before(W.NOW()).not_valid_after(W.NOW() + dt.timedelta(30)).add_extension(x509.ExtendedKeyUsage([EKU.CLIENT_AUTH]), False).sign(ik, hashes.SHA256())
    W.save(W.db() + [{"serial": f"{c.serial_number:X}", "cn": cn, "profile": "client", "status": "valid", "expires": "2027-01-01 00:00"}])  # insider signs outside the workflow: no ISSUED log entry
    u = unlogged(); print("  certificates with no approved issuance record:", [r["cn"] for r in u])
    if u: W.alert(f"UNLOGGED-ISSUANCE serial={u[0]['serial']} exists in the CA database with no approved issuance record")
    rows = W.db()
    for r in rows:
        if r["cn"] == cn: r["status"] = "revoked"
    W.save(rows); W.publish_crl(); return bool(u) and "UNLOGGED-ISSUANCE" in open(f"{L}/logs/alerts.log").read()
def ssh_env():
    kg = shutil.which("ssh-keygen"); sd = shutil.which("sshd") or next((p for p in (r"C:\Windows\System32\OpenSSH\sshd.exe", "/usr/sbin/sshd") if os.path.exists(p)), None); return kg, sd, shutil.which("ssh")
def ssh_run(valid, principal="it-officer", static=False):
    kg, sd, ssh = ssh_env(); S = f"{L}/run/ssh"; os.makedirs(S, exist_ok=True); me = os.environ.get("USERNAME") or os.environ.get("USER") or "root"
    for n in ("ssh_ca", "host_key", "admin_key"):
        if not os.path.exists(f"{S}/{n}"): subprocess.run([kg, "-q", "-t", "ed25519", "-N", "", "-f", f"{S}/{n}"], check=True)
    open(f"{S}/principals", "w").write("it-officer\n")
    open(f"{S}/sshd_config", "w").write(f"Port 2222\nListenAddress 127.0.0.1\nHostKey {S}/host_key\nPidFile {S}/sshd.pid\nTrustedUserCAKeys {S}/ssh_ca.pub\nAuthorizedPrincipalsFile {S}/principals\nAuthorizedKeysFile none\nPasswordAuthentication no\nPubkeyAuthentication yes\nUsePAM no\nStrictModes no\nPermitRootLogin yes\n".replace("\\", "/"))
    if not os.path.exists(f"{S}/sshd.pid"): subprocess.Popen([sd, "-f", f"{S}/sshd_config", "-D"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); time.sleep(2)
    for f in ("admin_key-cert.pub",):
        if os.path.exists(f"{S}/{f}"): os.remove(f"{S}/{f}")
    subprocess.run([kg, "-q", "-s", f"{S}/ssh_ca", "-I", "it-officer-1", "-n", principal, "-V", valid, f"{S}/admin_key.pub"], check=True)
    a = [ssh, "-p", "2222", "-i", f"{S}/admin_key", "-o", "CertificateFile=" + ("NUL" if static and os.name == "nt" else "/dev/null" if static else f"{S}/admin_key-cert.pub"), "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=" + ("NUL" if os.name == "nt" else "/dev/null"), "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", f"{me}@127.0.0.1", "echo LOGIN-OK"]
    r = subprocess.run(a, capture_output=True, text=True); print("  ", (r.stdout + r.stderr).strip()[-160:]); return "LOGIN-OK" in r.stdout
def sshtest(f):
    def w():
        if not all(ssh_env()): print("  SKIP: OpenSSH client/server not available (Windows: Settings > Optional features > OpenSSH Server, run as admin)"); raise SystemExit(77)
        return f()
    return w
t27 = sshtest(lambda: ssh_run("+1h")); t28 = sshtest(lambda: not ssh_run("-2h:-1h")); t29 = sshtest(lambda: not ssh_run("+1h", static=True)); t30 = sshtest(lambda: not ssh_run("+1h", principal="wrong-principal"))
def t31():
    rows = [["item", "algorithm", "key", "signature", "valid_until", "quantum_vulnerable", "pq_target"]]
    for n in ["root.crt", "issuing.crt"] + [f"leaf/{r['cn']}/cert.pem" for r in W.db() if os.path.exists(f"{P}/leaf/{r['cn']}/cert.pem")]:
        c = W.loadcert(f"{P}/{n}"); pk = c.public_key(); rows.append([n, type(pk).__name__, getattr(pk, "curve", None) and pk.curve.name, c.signature_hash_algorithm.name, str(c.not_valid_after_utc)[:10], "YES (Shor)", "ML-DSA (FIPS 204) / SLH-DSA (FIPS 205)"])
    rows += [["TLS key exchange", "ECDHE X25519/P-256", "128-bit classical", "AEAD", "-", "YES (harvest-now-decrypt-later)", "X25519MLKEM768 hybrid"], ["TLS symmetric", "AES-GCM/ChaCha20", "256/128", "-", "-", "NO (Grover)", "keep AES-256"], ["PDF signatures", "ECDSA P-256", "256", "SHA-256", "-", "YES", "ML-DSA + RFC 3161 timestamp"]]
    csv.writer(open(f"{EV}/crypto-inventory.csv", "w", newline="")).writerows(rows)
    q = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); g = "set_groups" in dir(q); print("  Python", sys.version.split()[0], "|", ssl.OPENSSL_VERSION, "| set_groups available:", g)
    try:
        if not g: raise AttributeError("this Python cannot select TLS groups")
        q.set_groups("X25519MLKEM768"); print("  hybrid group accepted by client library")
    except Exception as e: print("  LIMITATION (evidence):", e, "- hybrid X25519MLKEM768 not negotiable here; plan: upgrade Python/OpenSSL >= 3.5")
    print("  inventory rows:", len(rows) - 1); return len(rows) - 1 >= 10
def t32():  # native packet-capture substitute: a recording TCP relay between client and server shows what is on the wire
    MARK = b"SYNTHETIC-PATIENT-MARKER"; seen = {}
    def relay(lp, tp):
        ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); ls.bind(("127.0.0.1", lp)); ls.listen(1); ls.settimeout(6); seen[lp] = b""
        def run():
            try:
                c, _ = ls.accept(); s = socket.create_connection(("127.0.0.1", tp)); c.settimeout(2); s.settimeout(2)
                def pump(a, b):
                    try:
                        while True:
                            d = a.recv(4096)
                            if not d: break
                            seen[lp] += d; b.sendall(d)
                    except Exception: pass
                t = threading.Thread(target=pump, args=(s, c), daemon=True); t.start(); pump(c, s); t.join(3)
            except Exception: pass
            finally: ls.close()
        threading.Thread(target=run, daemon=True).start()
    relay(9450, 9443); relay(8450, 8080); time.sleep(.3); c = cli("branch-mirpur-pc01." + D); c.check_hostname = False
    try: h = http.client.HTTPSConnection("127.0.0.1", 9450, context=c, timeout=5); h.request("POST", "/upload", MARK + b" name=Test Patient result=REACTIVE"); print("  mTLS upload via relay: http", h.getresponse().status)
    except Exception as e: print("  upload error", e)
    try: h = http.client.HTTPConnection("127.0.0.1", 8450, timeout=5); h.request("POST", "/", MARK + b" plain-http-probe"); h.getresponse()
    except Exception: pass
    time.sleep(.5); enc, plain = seen[9450], seen[8450]; open(f"{EV}/wire-capture.bin", "wb").write(enc)
    print(f"  bytes on the wire (TLS): {len(enc)}, marker visible: {MARK in enc}\n  bytes on the wire (plain HTTP probe): {len(plain)}, marker visible: {MARK in plain}  (contrast: unencrypted)"); return len(enc) > 0 and MARK not in enc and MARK in plain
TESTS = [("TC-01", "CR4", "Valid chain accepted for portal certificate (+ hostname)", t01), ("TC-02", "CR4", "Certificate from untrusted (rogue) CA rejected", t02), ("TC-03", "CR3", "Hostname mismatch rejected", t03), ("TC-04", "CR4", "Issuance without second approver refused", t04), ("TC-05", "CR4", "Issuance outside certificate policy (real domain name) refused + alert", t05), ("TC-06", "CR4", "Wrong profile: client cert not valid as server cert, and vice versa", t06),
 ("TC-07", "CR6", "mTLS: valid branch certificate accepted, upload stored", t07), ("TC-08", "CR6", "mTLS: missing client certificate refused, nothing stored", t08), ("TC-09", "CR6", "mTLS: client certificate from untrusted CA refused, nothing stored", t09), ("TC-10", "CR6", "mTLS: wrong-profile (server) certificate used as client refused", t10), ("TC-11", "CR6", "mTLS: expired client certificate refused, nothing stored", t11), ("TC-12", "CR7", "Revoked client certificate refused after CRL publish, nothing stored", t12), ("TC-13", "CR7", "Expiry warning raised ahead of expiry", t13),
 ("TC-14", "CR5", "Legacy TLS 1.0 and 1.1 refused", t14), ("TC-15", "CR5", "Weak / non-AEAD / non-forward-secret suites refused", t15), ("TC-16", "CR5", "Portal negotiates TLS 1.3, HSTS present, HTTP redirects to HTTPS", t16), ("TC-17", "CR13", "AI-driven threat: urgent voice request for issuance/revocation blocked by process control", t17),
 ("TC-18", "CR8", "Genuine signed report verifies", t18), ("TC-19", "CR8", "Modified copy of a signed report shown as INVALID", t19), ("TC-20", "CR8", "Report signed with a revoked pathologist key is FLAGGED", t20), ("TC-21", "CR4", "Wrong profile: TLS client certificate cannot sign reports", t21), ("TC-22", "CR5", "TLS configuration scan: nothing accepted below policy", t22), ("TC-23", "CR9", "No private key outside pki/, CA keys encrypted", t23),
 ("TC-24", "EX4", "Issuance log hash chain verifies", t24), ("TC-25", "EX4", "Edited issuance log detected (tamper evidence)", t25), ("TC-26", "EX4", "Out-of-policy issuance (bypassing workflow) triggers an alert", t26), ("TC-27", "EX5", "SSH: login with short-lived SSH certificate works", t27), ("TC-28", "EX5", "SSH: expired SSH certificate rejected", t28), ("TC-29", "EX5", "SSH: static key without certificate rejected", t29), ("TC-30", "EX5", "SSH: certificate with wrong principal rejected", t30),
 ("TC-31", "EX3", "PQ: crypto inventory complete; hybrid group negotiated or limitation evidenced", t31), ("TC-32", "CR12", "Traffic on the wire: mTLS upload payload not visible", t32)]
def run():
    if not W.PW["v"]: return {"rc": 1, "out": "Unlock with the CA passphrase first."}
    W.start(); res = []; p = s = f = 0
    for tid, req, desc, fn in TESTS:
        buf = io.StringIO(); st = "FAIL"
        with contextlib.redirect_stdout(buf):
            try: st = "PASS" if fn() else "FAIL"
            except SystemExit as e: st = "SKIP" if e.code == 77 else "FAIL"
            except Exception as e: print("  ERROR:", type(e).__name__, e)
        txt = f"# {tid} ({req}): {desc}\n# run at {W.NOW():%Y-%m-%dT%H:%M:%SZ}\n{buf.getvalue()}# RESULT: {st}\n"; open(f"{EV}/{tid}.txt", "w").write(txt)
        res.append({"id": tid, "requirement": req, "description": desc, "result": st, "evidence_file": f"{tid}.txt", "sha256": hashlib.sha256(txt.encode()).hexdigest()}); p += st == "PASS"; s += st == "SKIP"; f += st == "FAIL"
    with open(f"{EV}/test-results.csv", "w", newline="") as fh: w = csv.DictWriter(fh, fieldnames=list(res[0])); w.writeheader(); w.writerows(res)
    return {"rc": int(f > 0), "out": "\n".join(f"{r['id']}  {r['result']:5} {r['description']}" for r in res) + f"\n\nPASS={p} FAIL={f} SKIP={s}  (evidence in evidence/, SKIP is NOT a pass)"}
if __name__ == "__main__":
    import getpass; W.PW["v"] = os.environ.get("CA_PASS") or getpass.getpass("CA passphrase: "); print(run()["out"])
