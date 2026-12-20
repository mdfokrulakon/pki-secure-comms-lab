# Run natively on Windows (no Linux, no WSL, no VM) - secured console (HTTPS + login)

## One-time setup
1. Install Python 3.11+ from python.org (tick "Add python.exe to PATH").
2. Unzip the project (e.g. C:\dhrubotara-pki-lab). Command Prompt in that folder: `py -m pip install cryptography pyHanko reportlab`
3. Add the lab names to the Windows hosts file (Notepad **as Administrator**, open `C:\Windows\System32\drivers\etc\hosts`, add one line, save):
   `127.0.0.1 console.dhrubotara.test portal.dhrubotara.test upload.dhrubotara.test`
4. If you used an older version: delete the old `pki`, `run`, `evidence`, `logs` folders first.

## Every time
1. Double-click `start-windows.bat`. First run: choose a CA passphrase (typed in the terminal only; the browser never sees it). Later runs: type it again.
2. The terminal prints (a) the lab root CA SHA-256 fingerprint and (b) an ACCESS CODE valid for this run only.
3. Open **https://console.dhrubotara.test:8800** and enter the access code.

## Easiest: open the console in the isolated lab browser
After `start-windows.bat` is running, double-click `lab-browser.bat`. It opens a separate throwaway Chrome/Edge profile that trusts only this lab root (nothing is installed in Windows or your normal browser). Chrome may show a yellow 'unsupported command-line flag' bar: that is expected for this isolated profile. For a clean padlock use the Firefox method below.

## Making the browser trust the console (so there is no "not secure" warning)
The course rule: the lab root certificate must NOT go into your everyday Windows or browser trust store. Use a separate, dedicated browser profile:
1. Install Firefox. Close it, press Win+R, run `firefox.exe -P`, create a profile named **lab**, start it.
2. Firefox > Settings > Privacy & Security > Certificates > View Certificates > Authorities > Import > choose `pki\root.crt` > tick "Trust this CA to identify websites".
3. Check the fingerprint shown there equals the one printed in the terminal.
4. Use this "lab" profile only for the console. Delete the profile at the end of the semester.
(Edge/Chrome use the Windows store, so do not import it there. Without importing, the browser will warn, which is correct behaviour for an untrusted CA; do not click through in your normal browser.)

## What is protected
HTTPS (TLS 1.2/1.3, strong suites only, certificate from the lab CA), access-code login with lockout after 5 bad tries, HttpOnly+Secure+SameSite cookie, CSRF header on every change, Host-header check, strict input validation (no path traversal), security headers (HSTS, CSP, X-Frame-Options, nosniff, no-store), CA passphrase never sent through the browser, everything bound to 127.0.0.1.
Known limits (write them in the report): the page needs 'unsafe-inline' in its CSP; access code is per-run, single user; one passphrase protects both CA keys in this lab version.

## Tests
Tests tab > Run all tests (32 tests; evidence in `evidence\`). TC-27..30 need Windows' optional OpenSSH Server, otherwise SKIP (not a pass).
