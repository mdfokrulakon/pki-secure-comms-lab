# Run on Windows 10/11 (WSL2 + web dashboard)

The lab uses Linux tools (OpenSSL, nginx, OpenSSH), so on Windows it runs inside WSL2 (Ubuntu) and you use it from your normal Windows browser.

1. **Install WSL2** (PowerShell as Administrator): `wsl --install -d Ubuntu`, restart, create a Linux user.
2. **Copy the project into the Linux home** (not /mnt/c: Windows disks break key permissions). In Ubuntu:
   `cp -r /mnt/c/Users/<you>/Downloads/dhrubotara-pki-lab ~/` (or unzip there), then `cd ~/dhrubotara-pki-lab`
3. **Install packages:**
   `sudo apt update && sudo apt install -y openssl nginx-light python3 python3-pip curl openssh-server openssh-client tcpdump python3-reportlab`
   `python3 -m pip install --user --break-system-packages pyHanko`
   `chmod +x scripts/*.sh app/upload_api.py tools/pdf_tool.py dashboard/server.py`
4. **Build the PKI once:** `./scripts/01_create_root.sh`, `./scripts/02_create_issuing.sh`, `./scripts/04_issue_lab_certs.sh`
   (then move `pki/root/private` somewhere offline, and record it in your build log).
5. **Start the website:** double-click `start-dashboard.bat` on Windows (or in Ubuntu: `python3 dashboard/server.py`),
   then open **http://localhost:8800** in Edge/Chrome.
6. In the page: Setup -> enter the ISSUING passphrase -> Start services. Then use the tabs
   (Issue/Revoke, Upload, Reports, Tests, Logs). The Tests tab runs all 32 tests and shows PASS/FAIL with evidence files.
   For TC-32 (packet capture) run `sudo -v` once in the Ubuntu window first, otherwise it shows SKIP.

Safety: the dashboard listens on 127.0.0.1 only; the passphrase stays in memory; use `.test` names and synthetic data only.
