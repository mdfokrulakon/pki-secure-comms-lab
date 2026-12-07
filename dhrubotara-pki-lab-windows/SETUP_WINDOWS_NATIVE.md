# Run natively on Windows (no Linux, no WSL, no VM)
1. Install Python 3.11+ from python.org (tick "Add python.exe to PATH").
2. Unzip the project, e.g. to C:\dhrubotara-pki-lab. Open Command Prompt there.
3. `py -m pip install cryptography pyHanko reportlab`
4. Double-click `start-windows.bat` (first run asks for a CA passphrase, builds the CA and the first certificates; then the dashboard opens at http://localhost:8800).
5. In the page: Setup -> type the passphrase -> Unlock -> Start services. Then use Issue/Revoke, Upload, Reports, Logs, Expiry check.
Security: everything listens on 127.0.0.1; do not install the lab root in your Windows trust store.
