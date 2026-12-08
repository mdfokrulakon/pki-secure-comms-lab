# PKI Secure Communications Lab

A hands-on public-key infrastructure lab for building and operating a private certificate authority and testing secure communications using TLS, mutual TLS, certificate revocation, signed PDF reports, SSH certificates, and post-quantum readiness checks.

This repository contains two variants:

- **[Linux lab](dhrubotara-pki-lab-linux/)** — the complete Ubuntu/Debian or WSL2 environment, including scripts, 32 validation tests, evidence capture, a browser dashboard, and an upload API.
- **[Windows lab](dhrubotara-pki-lab-windows/)** — Windows setup guides and wrappers for running the lab through WSL2 or the native Windows tooling.

## What the lab demonstrates

- A two-tier certificate authority: offline root CA and name-constrained issuing CA
- HTTPS portal and mutual-TLS branch uploads
- Certificate issuance controls, hash-chained audit records, and revocation
- Certificate Revocation Lists (CRLs) and expiry monitoring
- Signed PDF reports with offline signature verification
- SSH certificate authorities and short-lived SSH certificates
- TLS protocol and cipher policy scanning
- Cryptographic inventory and post-quantum hybrid-readiness probing
- Secret and private-key permission checks
- Packet-capture evidence for demonstration and testing
- 32 test cases with structured evidence output

## Choose a setup

### Linux or WSL2

Follow the **[Linux lab guide](dhrubotara-pki-lab-linux/README.md)**.

```bash
cd dhrubotara-pki-lab-linux
sudo apt update
sudo apt install -y openssl nginx-light python3 python3-pip curl openssh-server openssh-client tcpdump python3-reportlab
python3 -m pip install --user --break-system-packages pyHanko
chmod +x scripts/*.sh tools/*.py app/*.py dashboard/*.py

./scripts/01_create_root.sh
./scripts/02_create_issuing.sh
./scripts/04_issue_lab_certs.sh
./scripts/05_start.sh
```

Run the validation suite with:

```bash
sudo -E ./scripts/09_run_tests.sh
```

Test evidence is written to `dhrubotara-pki-lab-linux/evidence/`.

### Windows 10/11

Start with:

- **[Windows setup overview](dhrubotara-pki-lab-windows/SETUP_WINDOWS.md)** — recommended WSL2 setup
- **[Native Windows setup](dhrubotara-pki-lab-windows/SETUP_WINDOWS_NATIVE.md)** — native Windows instructions
- **[Windows lab guide](dhrubotara-pki-lab-windows/README.md)** — Windows-specific usage and dashboard notes

## Safety and isolation

This repository is a lab, not a production PKI.

- Use only synthetic identities, `.test` DNS names, and generated test material.
- Keep lab services bound to loopback unless you deliberately redesign the topology.
- Never commit private keys, passphrases, generated certificates, evidence containing sensitive data, or real organizational secrets.
- Move or destroy the offline root key when following the lab lifecycle.
- Remove the lab root from trust stores after completing the exercise.
- Treat test skips and failures honestly in reports; for example, packet-capture tests can require elevated privileges.

Review the existing `.gitignore` files before adding output or generated PKI material.

## Repository layout

```text
.
├── dhrubotara-pki-lab-linux/
│   ├── app/          # Upload API and supporting application code
│   ├── config/       # OpenSSL, nginx, and service configuration
│   ├── docs/         # Verification and laboratory documentation
│   ├── scripts/      # PKI build, service, audit, and test scripts
│   ├── site/         # HTTPS portal content
│   └── tools/        # PDF signing and utility tools
├── dhrubotara-pki-lab-windows/
│   ├── app/          # Windows-compatible application components
│   ├── dashboard/    # Browser dashboard
│   ├── scripts/      # Windows setup and helper scripts
│   └── tools/        # Windows utility tooling
└── LICENSE
```

## Test report verification

The Linux kit includes report signing and verification tools:

```bash
cd dhrubotara-pki-lab-linux
./scripts/11_sign_report.sh
./scripts/12_verify_report.sh
```

Use the [report verification guide](dhrubotara-pki-lab-linux/docs/VERIFY_REPORT_GUIDE.md) for expected output and verification steps.

## Known lab limitations

The kit intentionally documents its limitations instead of presenting the single-host demonstration as production-grade infrastructure. The most important limitations include:

- Root, issuing, and head-office functions are simulated on one host unless split into separate systems.
- Private CA keys are software-protected rather than held in TPM or hardware security modules.
- Revocation uses local CRLs rather than OCSP or stapling.
- Signed report timestamps are signer claims rather than RFC 3161 trusted timestamps.
- Post-quantum support depends on the OpenSSL version and supported algorithms on the host.

A production deployment would require stronger separation, hardware-backed keys, monitored revocation infrastructure, trusted time, lifecycle processes, and stricter access controls.

## License

This project is licensed under the [MIT License](LICENSE).
