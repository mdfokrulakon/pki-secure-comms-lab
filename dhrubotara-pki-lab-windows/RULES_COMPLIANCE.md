# Faculty rules (CSE487 Track 2) -> how this kit complies, and what YOUR GROUP must still do

| Faculty rule | How the kit complies | Your group must |
|---|---|---|
| Test only systems you own, in an isolated lab; never university/third-party/public systems | Every service binds to 127.0.0.1 only (nothing reachable from your network); no outbound connections are made | Write the authorization statement (report 11.3 / proposal): your PC, dates, owner |
| Use synthetic data only | Reports/uploads use synthetic IDs and text; page banner says "synthetic data" | Never type real patient or personal data |
| Only `.test` names; never a real organisation, person or domain in a certificate | The CA is name-constrained to `dhrubotara.test` and the issue policy refuses any other name (TC-05) | Never edit the policy to add real names |
| Never request certificates from public/licensed CAs for domains you do not control | The kit never contacts any CA | Do not do it manually either |
| Install the lab root only in lab environments, never your everyday OS/browser | Windows store is never touched. `lab-browser.bat` opens a SEPARATE throwaway Chrome/Edge profile that trusts only this root (pinned by SPKI hash); or use a dedicated Firefox "lab" profile | Do NOT import `pki\root.crt` into Windows, normal Chrome or Edge |
| Keep private keys/passphrases out of repositories, shared drives, chat groups and AI tools | CA keys encrypted; passphrase typed in the terminal only (never in the browser or on disk); `.gitignore` blocks `pki/`, `run/`, keys; TC-23 scans for leaked keys | Use a PRIVATE repo; run the Tests tab (TC-23) before every submission; never paste keys/passphrases here or into any AI tool |
| Destroy lab CA keys at the end of the semester and say so in the report | `end-of-semester-cleanup.bat` overwrites and deletes all keys, removes the lab browser profile | Run it, delete the Firefox lab profile, remove the hosts line, write the date in the report |
| Capture traffic only on your lab network | TC-32 captures only a loopback relay inside the program | Use Wireshark only on the loopback adapter, never on Wi-Fi |
| Do not create synthetic voice or video of any real person | AI-threat test is a written role-play (TC-17), no audio/video | Perform the role-play with members only |
| Run downgrade/negative tests only against your own lab servers | Tests target 127.0.0.1 only | - |
| Report any real vulnerability found incidentally to the instructor, do not publish | - | Tell your instructor |
| Generative AI allowed with full disclosure (Form B); every student can explain, justify, modify AI-assisted work | Source is readable and commented; handbook has viva Q&A | Declare Claude in Form B; each member reads and runs every script; be able to change any line in the viva |
| Work must be the group's own with sources cited | Report drafts cite sources; laws flagged "verify" | Rewrite in your own words; verify laws and ATT&CK IDs yourselves; claim only your real contributions |

## Security of the console itself
HTTPS (TLS 1.2/1.3, strong suites) with a certificate from the lab CA; per-run access code with lockout; HttpOnly+Secure+SameSite cookie; CSRF header; Host check; strict input validation; HSTS/CSP/X-Frame-Options/nosniff/no-store; CA passphrase never sent through the browser.
Known limits (state them in the report): inline scripts are allowed in the page's CSP; one access code per run; one passphrase protects both CA keys in this lab version; "Not secure" appears in a normal browser because it does not (and must not) trust the lab root.
