# Dhrubotara PKI Lab Kit (CSE487 Track 2)

Two-tier private CA - TLS portal - mutual-TLS branch uploads - CRL revocation - expiry monitoring - dual-control
issuance (AI-impersonation defence) - signed PDF reports - 3 extensions (EX3 PQ readiness, EX4 issuance transparency,
EX5 SSH CA) - 32-test validation suite with evidence + SHA-256. Everything binds to 127.0.0.1, `.test` names, synthetic data.

## Requirements (Ubuntu/Debian or WSL2)
    sudo apt install -y openssl nginx-light python3 python3-pip curl openssh-server openssh-client tcpdump
    pip install --break-system-packages pyhanko reportlab      # or use a venv
    chmod +x scripts/*.sh tools/pdf_tool.py app/upload_api.py
Do NOT enable system nginx/sshd services; the kit starts private copies (nginx 8080/8443/9443, sshd 2222) as a normal process.
(tcpdump capture needs `sudo`; Wireshark on interface `lo` is an alternative. Without tcpdump TC-32 shows SKIP, which is not a pass.)

## Run (about 15 minutes)
    ./scripts/01_create_root.sh        # offline root CA (ROOT passphrase)
    ./scripts/02_create_issuing.sh     # issuing CA (ROOT once more + ISSUING passphrase)
    # -> move pki/root/private to the offline root VM / USB. Record this in your build log.
    ./scripts/04_issue_lab_certs.sh    # portal, upload API, 2 branch PCs, pathologist-01
    ./scripts/05_start.sh              # nginx + upload API   (PQ_HYBRID=1 ./scripts/05_start.sh for EX3 on OpenSSL>=3.5)
    sudo -E ./scripts/09_run_tests.sh  # 32 tests; evidence in ./evidence ; results in evidence/test-results.csv
`sudo -E` keeps your exported passphrase variables for the tcpdump test only; or run without sudo and let TC-32 SKIP, then run
`sudo -E ./scripts/18_capture_demo.sh` separately. Never keep passphrases in files; `unset ROOT_PASS ISSUING_PASS` afterwards.

## Script map
| Script | Purpose | Requirement |
|---|---|---|
| 01/02 create root, issuing | offline root, name-constrained issuing CA | CR4, CR9 |
| 03 issue | the ONLY issuance path: dual control, ticket channel, naming rules, max validity, hash-chained log | CR4, CR13 |
| 04 issue lab certs | initial portal/API/branch/signing certs | CR4 |
| 05/06 start/stop | nginx (TLS, mTLS, CRL) + upload API | CR5, CR6 |
| 07 revoke, 08 publish CRL | dual-control revocation, CRL (7 d) + reload | CR7 |
| 09 run tests | TC-01..TC-32 | CR12 |
| 10 expiry monitor | cron-able; warns 30 d ahead; also CRL freshness | CR7 |
| 11/12 sign/verify report | PDF signature, offline verification | CR8 |
| 13 issuance audit | log hash chain + CA-database reconciliation alert | EX4 |
| 14 ssh ca | short-lived SSH certificates, static keys disabled | EX5 |
| 15 pq inventory | crypto inventory + hybrid-group probe | EX3 |
| 16 tls scan | every protocol/suite vs policy | CR5 |
| 17 secret scan | no keys outside pki/, permissions, fingerprints | CR9 |
| 18 capture demo | pcap proving payload not on the wire | CR12 |

## Live demo order (matches Section 11.2 of the spec)
1. topology + isolation (`ss -ltn | grep -E '8080|8443|9443|2222'` shows 127.0.0.1 only)  2. chain + root offline
(`openssl x509 -in pki/root/certs/root.crt -noout -subject -fingerprint -sha256`, show root key is NOT on the CA host)
3. portal over HTTPS (browser in the LAB VM, or `curl -v`)  4. `./scripts/16_tls_scan.sh`, then TC-14/TC-15 refusals
5. valid upload, then untrusted / expired / revoked client (TC-07..TC-12) with `tail logs/nginx-error.log logs/upload-app.log`
6. `./scripts/07_revoke.sh` live + CRL + rejection  7. `./scripts/10_expiry_monitor.sh` warning
8. `./scripts/11_sign_report.sh` then `12_verify_report.sh` (genuine), edit a byte and verify (invalid)  9. TC-17 AI test
10. extensions (13, 14, 15) 11. residual risk. Say the test ID aloud for each step; keep timestamps visible.

## Design notes you must be able to defend
* ECDSA P-384 CA keys, P-256 leaf keys. Issuing CA is name-constrained to `dhrubotara.test`. Validity: server/client 90 d,
  signing 365 d, issuing 5 y, root 10 y; issuing CRL 7 d, root CRL 365 d (root must be powered on to renew it - put in the calendar).
* Revocation is a CRL file local to the head-office server, so branch-link failure does not affect it. The real risk is an EXPIRED
  CRL (fails closed for all branches) - monitored 2 days ahead. Write this as decision D-02 with its residual risk.
* Legacy branch PC: this server refuses TLS<1.2. Recommended decision: isolated TLS-terminating proxy for that one PC with
  its own listener + compensating controls. You must write and justify your own decision (CR11).
* Keys never travel: the requester generates keys; only CSRs go to the CA. No passphrases or keys in the repo (.gitignore).
* At semester end: destroy lab CA keys, remove the lab root from every trust store, state both in the report.

## Honest limits of this kit (write them in the report, section 15)
* Single-host replica: real separation of root VM / CA VM / head office / branch is by directory + discipline unless you split VMs.
* CA keys are software keys (EX2 not attempted): a TPM/PKCS#11 token is the production answer.
* CRL only (no OCSP/stapling): chosen for 2-IT-officer simplicity and branch-link failures.
* No RFC 3161 trusted timestamp: signature time is the signer's claim; long-term validity (LTV) needs a TSA - see adaptation plan.
* PQ: classical algorithms only; hybrid group needs OpenSSL >= 3.5 (probe documents the result on your machine).
