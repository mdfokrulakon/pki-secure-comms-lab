# How to check that a Dhrubotara report is genuine (one page, for doctors and employers)

**Why:** anyone can edit a PDF. A genuine Dhrubotara report carries a digital signature that breaks if even one
character is changed after the pathologist approved it.

## Option A - in your normal PDF reader (no technical skill needed)
1. Open the report in Adobe Acrobat Reader (free) or another reader that shows signatures.
2. Look at the signature panel / blue banner at the top.
3. **Good sign:** "Signed by pathologist-NN ... Dhrubotara" and "Document has not been modified since signing".
4. **Bad sign:** "Signature is invalid" / "Document has been altered" -> do NOT rely on the report.
5. If the reader says "signer's identity is unknown", that only means your computer does not yet trust the
   Dhrubotara root certificate. Install it once from the Dhrubotara website (compare its fingerprint by phone with the
   number printed on the laboratory's letterhead), or use Option B.

## Option B - ask Dhrubotara (always works, 1 minute)
Send the file to the verification desk; they run `./scripts/12_verify_report.sh <file>`, which answers
GENUINE / INVALID / FLAGGED (revoked signer) and tells you the date the signature was made.

## Option C - IT staff (command line)
`./scripts/12_verify_report.sh report.signed.pdf` -> exit code 0 and the line "GENUINE".

## What the three answers mean
| Answer | Meaning | What to do |
|---|---|---|
| GENUINE | unmodified, signed by a valid Dhrubotara pathologist certificate | rely on it |
| INVALID | changed after signing, or not signed by Dhrubotara | reject; report to Dhrubotara |
| FLAGGED (revoked) | the signing key was withdrawn (e.g. suspected theft) | re-request a fresh report |

(Lab note: forwarded copies over chat apps keep the signature as long as the PDF file itself is forwarded, not a screenshot.)
